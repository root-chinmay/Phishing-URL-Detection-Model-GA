import React, { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Download,
  FileSpreadsheet,
  Play,
  Square,
  Upload
} from 'lucide-react';
import { parseCsv, RESULTS_CSV_COLUMNS, toCsv } from '../engine/batch/csv';
import {
  detectColumns,
  isModelOutputColumn,
  normaliseLabel
} from '../engine/batch/labels';
import {
  buildSummaryCsvRows,
  computeMetrics,
  formatRatioPercent
} from '../engine/batch/metrics';
import { formatResultRowsForCsv, runBatch } from '../engine/batch/runBatch';
import type {
  BatchInputRow,
  BatchProgress,
  BatchResultRow,
  NormalisedLabel,
  RuleMetrics
} from '../engine/batch/types';

const MAX_DATA_ROWS = 20000;
const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024;
const numberFmt = new Intl.NumberFormat();

interface ParsedUpload {
  fileName: string;
  baseName: string;
  hasHeader: boolean;
  headers: string[];
  dataRows: string[][];
  detectedUrlCol: number;
  detectedLabelCol: number | null;
}

function formatTimestampForFilename(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  const y = date.getFullYear();
  const m = pad(date.getMonth() + 1);
  const d = pad(date.getDate());
  const hh = pad(date.getHours());
  const mm = pad(date.getMinutes());
  return `${y}${m}${d}-${hh}${mm}`;
}

function triggerCsvDownload(filename: string, csvContent: string) {
  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 100);
}

const RuleCard: React.FC<{
  title: string;
  subtitle: string;
  metrics: RuleMetrics;
  accentClass: string;
}> = ({ title, subtitle, metrics, accentClass }) => (
  <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-3">
    <div>
      <h4 className={`text-xs font-bold uppercase tracking-wider ${accentClass}`}>
        {title}
      </h4>
      <p className="text-[11px] text-slate-400 mt-0.5">{subtitle}</p>
    </div>

    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
      <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
        <span className="text-[10px] text-slate-400 block">FPR</span>
        <span className="font-mono font-bold text-white">
          {formatRatioPercent(metrics.fpr)}
        </span>
      </div>
      <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
        <span className="text-[10px] text-slate-400 block">Recall</span>
        <span className="font-mono font-bold text-white">
          {formatRatioPercent(metrics.recall)}
        </span>
      </div>
      <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
        <span className="text-[10px] text-slate-400 block">Precision</span>
        <span className="font-mono font-bold text-white">
          {formatRatioPercent(metrics.precision)}
        </span>
      </div>
      <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
        <span className="text-[10px] text-slate-400 block">F1</span>
        <span className="font-mono font-bold text-white">
          {formatRatioPercent(metrics.f1)}
        </span>
      </div>
    </div>

    <div className="grid grid-cols-4 gap-2 text-center text-[11px] font-mono pt-1">
      <div className="p-2 rounded bg-slate-900/70 border border-slate-800/70">
        <span className="text-slate-400 block text-[10px]">TP</span>
        <span className="text-emerald-400 font-semibold">{numberFmt.format(metrics.tp)}</span>
      </div>
      <div className="p-2 rounded bg-slate-900/70 border border-slate-800/70">
        <span className="text-slate-400 block text-[10px]">FP</span>
        <span className="text-rose-400 font-semibold">{numberFmt.format(metrics.fp)}</span>
      </div>
      <div className="p-2 rounded bg-slate-900/70 border border-slate-800/70">
        <span className="text-slate-400 block text-[10px]">TN</span>
        <span className="text-cyan-300 font-semibold">{numberFmt.format(metrics.tn)}</span>
      </div>
      <div className="p-2 rounded bg-slate-900/70 border border-slate-800/70">
        <span className="text-slate-400 block text-[10px]">FN</span>
        <span className="text-amber-400 font-semibold">{numberFmt.format(metrics.fn)}</span>
      </div>
    </div>
  </div>
);

export const BatchTestPanel: React.FC = () => {
  const detectorVersion =
    typeof __GIT_COMMIT__ !== 'undefined' && __GIT_COMMIT__ ? __GIT_COMMIT__ : 'unknown';

  const fileInputRef = useRef<HTMLInputElement>(null);
  const abortRef = useRef<AbortController | null>(null);

  const [isDragging, setIsDragging] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);
  const [parsedUpload, setParsedUpload] = useState<ParsedUpload | null>(null);
  const [urlColIndex, setUrlColIndex] = useState<number>(0);
  const [labelColIndex, setLabelColIndex] = useState<number | null>(null);
  const [defaultLabel, setDefaultLabel] = useState<NormalisedLabel>('unknown');
  const [resolveShorteners, setResolveShorteners] = useState<boolean>(false);

  const [isRunning, setIsRunning] = useState<boolean>(false);
  const [wasCancelled, setWasCancelled] = useState<boolean>(false);
  const [resultsClearedNotice, setResultsClearedNotice] = useState<boolean>(false);
  const [progress, setProgress] = useState<BatchProgress>({ scored: 0, total: 0 });
  const [results, setResults] = useState<BatchResultRow[] | null>(null);
  const [lastRunShortenerMode, setLastRunShortenerMode] = useState<'on' | 'off'>('off');

  const clearStaleResults = () => {
    if (results !== null) {
      setResults(null);
      setWasCancelled(false);
      setResultsClearedNotice(true);
      setProgress({ scored: 0, total: parsedUpload?.dataRows.length ?? 0 });
    }
  };

  const handleFile = async (file: File) => {
    setFileError(null);
    setResults(null);
    setWasCancelled(false);
    setResultsClearedNotice(false);

    const lowerName = file.name.toLowerCase();
    if (lowerName.endsWith('.xlsx') || lowerName.endsWith('.xls')) {
      setParsedUpload(null);
      setFileError(
        "Excel files aren't supported. In Excel use File → Save As → CSV UTF-8, then import that file."
      );
      return;
    }

    if (!lowerName.endsWith('.csv')) {
      setParsedUpload(null);
      setFileError('Please select a .csv file.');
      return;
    }

    if (file.size === 0) {
      setParsedUpload(null);
      setFileError('The selected CSV file is empty.');
      return;
    }

    if (file.size > MAX_FILE_SIZE_BYTES) {
      const sizeMb = (file.size / (1024 * 1024)).toFixed(1);
      setParsedUpload(null);
      setFileError(
        `File size (${sizeMb} MB) exceeds the 10 MB limit. Please upload a CSV with at most ${numberFmt.format(MAX_DATA_ROWS)} rows.`
      );
      return;
    }

    const text = await file.text();
    let allRows: string[][];
    try {
      allRows = parseCsv(text);
    } catch (err) {
      setParsedUpload(null);
      setFileError(
        err instanceof Error ? err.message : 'Failed to parse CSV file.'
      );
      return;
    }

    if (allRows.length === 0) {
      setParsedUpload(null);
      setFileError('The selected CSV file is empty.');
      return;
    }

    const detected = detectColumns(allRows[0], allRows[1]);
    const dataRows = detected.hasHeader ? allRows.slice(1) : allRows;

    if (dataRows.length === 0) {
      setParsedUpload(null);
      setFileError('No data rows found in this CSV file.');
      return;
    }

    if (dataRows.length > MAX_DATA_ROWS) {
      setParsedUpload(null);
      setFileError(
        `File has ${numberFmt.format(dataRows.length)} data rows, which exceeds the ${numberFmt.format(MAX_DATA_ROWS)}-row limit.`
      );
      return;
    }

    const baseName = file.name.replace(/\.csv$/i, '') || 'batch';
    setParsedUpload({
      fileName: file.name,
      baseName,
      hasHeader: detected.hasHeader,
      headers: detected.headers,
      dataRows,
      detectedUrlCol: detected.urlColIndex,
      detectedLabelCol: detected.labelColIndex
    });
    setUrlColIndex(detected.urlColIndex);
    setLabelColIndex(detected.labelColIndex);
    setDefaultLabel('unknown');
    setProgress({ scored: 0, total: dataRows.length });
  };

  const handleRunTest = async () => {
    if (!parsedUpload || isRunning) return;

    if (
      labelColIndex !== null &&
      isModelOutputColumn(parsedUpload.headers[labelColIndex] ?? '')
    ) {
      setFileError(
        'Cannot use a model-output column as the ground-truth label column.'
      );
      return;
    }

    const inputRows: BatchInputRow[] = parsedUpload.dataRows.map((cells, idx) => {
      const rawUrl = cells[urlColIndex] ?? '';
      if (labelColIndex !== null) {
        const rawLabel = cells[labelColIndex] ?? '';
        return {
          rowNumber: idx + 1,
          url: rawUrl,
          originalLabelRaw: rawLabel,
          originalLabel: normaliseLabel(rawLabel)
        };
      }
      return {
        rowNumber: idx + 1,
        url: rawUrl,
        originalLabelRaw: '',
        originalLabel: defaultLabel
      };
    });

    const controller = new AbortController();
    abortRef.current = controller;
    setIsRunning(true);
    setWasCancelled(false);
    setResultsClearedNotice(false);
    setResults(null);
    setLastRunShortenerMode(resolveShorteners ? 'on' : 'off');
    setProgress({ scored: 0, total: inputRows.length });

    try {
      const scored = await runBatch(
        inputRows,
        {
          resolveShorteners,
          detectorVersion
        },
        (p) => setProgress(p),
        controller.signal
      );
      setResults(scored);
      if (controller.signal.aborted) {
        setWasCancelled(true);
      }
    } finally {
      setIsRunning(false);
      abortRef.current = null;
    }
  };

  const handleCancel = () => {
    abortRef.current?.abort();
  };

  const metrics = useMemo(() => {
    if (!results) return null;
    return computeMetrics(results);
  }, [results]);

  const maxBinCount = useMemo(() => {
    if (!metrics) return 1;
    return Math.max(1, ...metrics.histogram.map((b) => b.count));
  }, [metrics]);

  const handleDownloadResults = () => {
    if (!results || !parsedUpload) return;
    const stamp = formatTimestampForFilename(new Date());
    const csv = toCsv(formatResultRowsForCsv(results), RESULTS_CSV_COLUMNS);
    triggerCsvDownload(`batch_results_${parsedUpload.baseName}_${stamp}.csv`, csv);
  };

  const handleDownloadSummary = () => {
    if (!metrics || !parsedUpload) return;
    const stamp = formatTimestampForFilename(new Date());
    const summaryRows = buildSummaryCsvRows({
      inputFile: parsedUpload.fileName,
      detectorVersion,
      shortenerResolution: lastRunShortenerMode,
      metrics
    });
    const csv = toCsv(summaryRows, ['section', 'metric', 'value']);
    triggerCsvDownload(`batch_summary_${parsedUpload.baseName}_${stamp}.csv`, csv);
  };

  const previewRows = parsedUpload ? parsedUpload.dataRows.slice(0, 5) : [];
  const blockedModelOutputCols = parsedUpload
    ? parsedUpload.headers.filter((h) => isModelOutputColumn(h))
    : [];
  const progressPct =
    progress.total > 0 ? Math.min(100, Math.round((progress.scored / progress.total) * 100)) : 0;

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/70 border border-slate-800 rounded-2xl p-6 shadow-xl space-y-6">
        {/* 1. Header */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-white flex items-center space-x-2">
              <FileSpreadsheet className="w-5 h-5 text-blue-400" />
              <span>Batch URL Test</span>
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Upload a CSV of URLs (up to 20,000 rows) to measure the live detector and export per-URL results and confusion-matrix metrics.
            </p>
          </div>
          <span className="text-[11px] font-mono px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-slate-300 self-start sm:self-auto">
            Detector build: {detectorVersion}
          </span>
        </div>

        {/* 2. File Picker (Button + Drag-and-drop zone) */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setIsDragging(false);
            const dropped = e.dataTransfer.files?.[0];
            if (dropped) void handleFile(dropped);
          }}
          onClick={() => fileInputRef.current?.click()}
          className={`border-2 border-dashed rounded-xl p-6 text-center cursor-pointer transition-all bg-slate-950/60 ${
            isDragging
              ? 'border-blue-500 bg-blue-500/10'
              : 'border-slate-700 hover:border-blue-500/60'
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".csv,.xlsx,.xls,text/csv"
            onChange={(e) => {
              const selected = e.target.files?.[0];
              if (selected) void handleFile(selected);
              e.target.value = '';
            }}
            className="hidden"
          />
          <Upload className="w-7 h-7 text-slate-400 mx-auto mb-2" />
          <p className="text-xs font-medium text-slate-200">
            Drop a <span className="font-mono text-cyan-300">.csv</span> file here or click to choose a file
          </p>
          <p className="text-[11px] text-slate-500 mt-1">
            UTF-8 CSV (comma, semicolon, or tab delimited; max 20,000 data rows)
          </p>
        </div>

        {fileError && (
          <div className="p-3.5 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-start space-x-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{fileError}</span>
          </div>
        )}

        {/* 3. File details, preview, column overrides & options */}
        {parsedUpload && (
          <div className="space-y-4 p-4 rounded-xl bg-slate-950/70 border border-slate-800">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800 text-slate-200 font-mono">
                File: {parsedUpload.fileName}
              </span>
              <span className="px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800 text-cyan-300 font-mono">
                Rows: {numberFmt.format(parsedUpload.dataRows.length)}
              </span>
              <span className="px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800 text-slate-300">
                Detected URL col:{' '}
                <strong className="text-white">
                  {parsedUpload.headers[parsedUpload.detectedUrlCol]}
                </strong>
              </span>
              <span className="px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800 text-slate-300">
                Detected label col:{' '}
                <strong className="text-white">
                  {parsedUpload.detectedLabelCol !== null
                    ? parsedUpload.headers[parsedUpload.detectedLabelCol]
                    : '— none —'}
                </strong>
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">URL Column</label>
                <select
                  value={urlColIndex}
                  onChange={(e) => {
                    setUrlColIndex(Number(e.target.value));
                    clearStaleResults();
                  }}
                  disabled={isRunning}
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 focus:outline-none focus:border-blue-500"
                >
                  {parsedUpload.headers.map((h, idx) => (
                    <option key={idx} value={idx}>
                      {h} (col {idx + 1})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Label Column</label>
                <select
                  value={labelColIndex === null ? '' : String(labelColIndex)}
                  onChange={(e) => {
                    const nextVal = e.target.value === '' ? null : Number(e.target.value);
                    if (
                      nextVal !== null &&
                      isModelOutputColumn(parsedUpload.headers[nextVal] ?? '')
                    ) {
                      return;
                    }
                    setLabelColIndex(nextVal);
                    clearStaleResults();
                  }}
                  disabled={isRunning}
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 focus:outline-none focus:border-blue-500"
                >
                  <option value="">— none —</option>
                  {parsedUpload.headers.map((h, idx) => {
                    const blocked = isModelOutputColumn(h);
                    return (
                      <option key={idx} value={idx} disabled={blocked}>
                        {h} (col {idx + 1}){blocked ? ' — model output (blocked)' : ''}
                      </option>
                    );
                  })}
                </select>
              </div>

              {labelColIndex === null && (
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    Label for all rows in this file
                  </label>
                  <select
                    value={defaultLabel}
                    onChange={(e) => {
                      setDefaultLabel(e.target.value as NormalisedLabel);
                      clearStaleResults();
                    }}
                    disabled={isRunning}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 focus:outline-none focus:border-blue-500"
                  >
                    <option value="unknown">Unknown</option>
                    <option value="benign">Benign</option>
                    <option value="phishing">Phishing</option>
                  </select>
                </div>
              )}
            </div>

            {blockedModelOutputCols.length > 0 && (
              <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-300 flex items-start space-x-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>
                  Model-output column(s) detected ({blockedModelOutputCols.join(', ')}). They are disabled in the Label Column selector to prevent self-evaluation.
                </span>
              </div>
            )}

            {/* 5-row preview table */}
            <div className="overflow-x-auto rounded-lg border border-slate-800">
              <table className="w-full text-left text-[11px] border-collapse">
                <thead>
                  <tr className="bg-slate-900 text-slate-400 border-b border-slate-800">
                    <th className="py-2 px-3 w-12">#</th>
                    <th className="py-2 px-3">URL ({parsedUpload.headers[urlColIndex]})</th>
                    <th className="py-2 px-3 w-44">
                      Label (
                      {labelColIndex !== null
                        ? parsedUpload.headers[labelColIndex]
                        : `default: ${defaultLabel}`}
                      )
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 font-mono text-slate-200">
                  {previewRows.map((row, idx) => {
                    const rawUrl = row[urlColIndex] ?? '';
                    const rawLbl =
                      labelColIndex !== null ? row[labelColIndex] ?? '' : defaultLabel;
                    return (
                      <tr key={idx} className="bg-slate-950/60">
                        <td className="py-1.5 px-3 text-slate-500">{idx + 1}</td>
                        <td className="py-1.5 px-3 truncate max-w-md">{rawUrl || '(empty)'}</td>
                        <td className="py-1.5 px-3 text-slate-300">{rawLbl || '(empty)'}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Shortener resolution toggle */}
            <label className="flex items-center space-x-2 text-xs text-slate-300 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={resolveShorteners}
                onChange={(e) => {
                  setResolveShorteners(e.target.checked);
                  clearStaleResults();
                }}
                disabled={isRunning}
                className="accent-blue-600 w-4 h-4 rounded"
              />
              <span>
                Resolve short links (slower; matches the live Scanner; depends on network)
              </span>
            </label>
          </div>
        )}

        {resultsClearedNotice && !results && !isRunning && parsedUpload && (
          <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/20 text-xs text-amber-300">
            Settings changed — previous results were cleared. Click <strong>Run test</strong> to re-evaluate.
          </div>
        )}

        {/* 4. Run Test / Progress / Cancel */}
        <div className="flex flex-wrap items-center gap-3">
          <button
            onClick={handleRunTest}
            disabled={!parsedUpload || isRunning}
            className="px-5 py-2.5 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed text-white rounded-xl text-xs font-semibold flex items-center space-x-2 shadow-lg shadow-blue-600/25 transition-all cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{isRunning ? 'Running Batch Test...' : 'Run test'}</span>
          </button>

          {isRunning && (
            <button
              onClick={handleCancel}
              className="px-4 py-2.5 bg-rose-600/20 hover:bg-rose-600/30 text-rose-300 border border-rose-500/40 rounded-xl text-xs font-semibold flex items-center space-x-1.5 transition-all cursor-pointer"
            >
              <Square className="w-3.5 h-3.5" />
              <span>Cancel</span>
            </button>
          )}
        </div>

        {(isRunning || (results && progress.total > 0)) && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs text-slate-300 font-mono">
              <span>
                Scored {numberFmt.format(progress.scored)} / {numberFmt.format(progress.total)}
                {wasCancelled ? ' (cancelled — partial results retained)' : ''}
              </span>
              <span>{progressPct}%</span>
            </div>
            <div className="w-full h-2.5 rounded-full bg-slate-950 border border-slate-800 overflow-hidden">
              <div
                className="h-full bg-blue-500 transition-all duration-150"
                style={{ width: `${progressPct}%` }}
              />
            </div>
          </div>
        )}

        {/* 5. Results & Metrics */}
        {metrics && results && (
          <div className="space-y-6 pt-2 border-t border-slate-800">
            {/* Evaluation Coverage Banner */}
            <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex flex-wrap items-center gap-3">
                <span className="text-slate-300">
                  Valid ground-truth labels:{' '}
                  <strong className="font-mono text-emerald-400">
                    {numberFmt.format(metrics.labelledRows)}
                  </strong>{' '}
                  <span className="text-slate-500">
                    / {numberFmt.format(metrics.totalRows)} total
                  </span>
                </span>
                <span className="text-slate-300">
                  Excluded from evaluation:{' '}
                  <strong className="font-mono text-amber-300">
                    {numberFmt.format(metrics.totalRows - metrics.labelledRows)}
                  </strong>
                  {metrics.totalRows - metrics.labelledRows > 0 && (
                    <span className="text-slate-400 ml-1">
                      ({numberFmt.format(Math.max(0, metrics.totalRows - metrics.labelledRows - metrics.errorRows))} unknown label,{' '}
                      {numberFmt.format(metrics.errorRows)} error)
                    </span>
                  )}
                </span>
              </div>
              {metrics.labelledRows === 0 && (
                <span className="text-amber-300 text-[11px]">
                  No benign/phishing ground-truth labels — confusion metrics show N/A.
                </span>
              )}
            </div>

            {/* Strict vs Cautious Metric Cards */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <RuleCard
                title="Strict Rule"
                subtitle="Predicted phishing iff classification === 'malicious'"
                metrics={metrics.strict}
                accentClass="text-rose-400"
              />
              <RuleCard
                title="Cautious Rule"
                subtitle="Predicted phishing iff classification is 'malicious' or 'uncertain'"
                metrics={metrics.cautious}
                accentClass="text-amber-400"
              />
            </div>

            {/* Class counts & Summary stats */}
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                <span className="text-[11px] text-slate-400 block">Legitimate</span>
                <span className="font-mono text-lg font-bold text-emerald-400">
                  {numberFmt.format(metrics.classCounts.legitimate)}
                </span>
              </div>
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                <span className="text-[11px] text-slate-400 block">Uncertain</span>
                <span className="font-mono text-lg font-bold text-amber-400">
                  {numberFmt.format(metrics.classCounts.uncertain)}
                </span>
              </div>
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                <span className="text-[11px] text-slate-400 block">Malicious</span>
                <span className="font-mono text-lg font-bold text-rose-400">
                  {numberFmt.format(metrics.classCounts.malicious)}
                </span>
              </div>
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                <span className="text-[11px] text-slate-400 block">Mean / Median Risk</span>
                <span className="font-mono text-sm font-bold text-white">
                  {metrics.meanRisk === null ? 'N/A' : `${metrics.meanRisk.toFixed(1)}%`} /{' '}
                  {metrics.medianRisk === null ? 'N/A' : `${metrics.medianRisk.toFixed(1)}%`}
                </span>
              </div>
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                <span className="text-[11px] text-slate-400 block">Unique Domains</span>
                <span className="font-mono text-lg font-bold text-cyan-300">
                  {numberFmt.format(metrics.uniqueDomains)}
                </span>
              </div>
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                <span className="text-[11px] text-slate-400 block">Duplicate URLs</span>
                <span className="font-mono text-lg font-bold text-slate-200">
                  {numberFmt.format(metrics.duplicateUrls)}
                </span>
              </div>
            </div>

            {/* Risk Score Histogram */}
            <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-3">
              <h4 className="text-xs font-semibold text-white">
                Risk Score Distribution (0–100%)
              </h4>
              <div className="space-y-2">
                {metrics.histogram.map((bin) => {
                  const widthPct = Math.round((bin.count / maxBinCount) * 100);
                  return (
                    <div key={bin.label} className="flex items-center gap-3 text-[11px] font-mono">
                      <span className="w-14 text-slate-400 shrink-0">{bin.label}</span>
                      <div className="flex-1 h-4 bg-slate-900 rounded overflow-hidden border border-slate-800">
                        <div
                          className={`h-full ${
                            bin.min >= 60
                              ? 'bg-rose-500/80'
                              : bin.min >= 40
                              ? 'bg-amber-500/80'
                              : 'bg-emerald-500/80'
                          }`}
                          style={{ width: `${widthPct}%` }}
                        />
                      </div>
                      <span className="w-16 text-right text-slate-200">
                        {numberFmt.format(bin.count)}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Top FP Domains & Top FP Reasons (Cautious Rule) */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2">
                <h4 className="text-xs font-semibold text-white">
                  Top False-Positive Domains (Cautious Rule)
                </h4>
                {metrics.topFpDomainsCautious.length === 0 ? (
                  <p className="text-xs text-slate-500">No cautious false positives.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs border-collapse">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-400 text-[11px]">
                          <th className="py-1.5 pr-3">Domain</th>
                          <th className="py-1.5 px-3 text-right">Count</th>
                          <th className="py-1.5 pl-3 text-right">Mean Risk</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60 font-mono text-[11px] text-slate-200">
                        {metrics.topFpDomainsCautious.map((item) => (
                          <tr key={item.domain}>
                            <td className="py-1.5 pr-3 truncate max-w-[200px]">{item.domain}</td>
                            <td className="py-1.5 px-3 text-right">{numberFmt.format(item.count)}</td>
                            <td className="py-1.5 pl-3 text-right text-amber-300">
                              {item.meanRisk.toFixed(1)}%
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2">
                <h4 className="text-xs font-semibold text-white">
                  Top False-Positive Reasons (Cautious Rule)
                </h4>
                {metrics.topFpReasonsCautious.length === 0 ? (
                  <p className="text-xs text-slate-500">No cautious false-positive reasons.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs border-collapse">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-400 text-[11px]">
                          <th className="py-1.5 pr-3">Factor</th>
                          <th className="py-1.5 pl-3 text-right">Count</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60 font-mono text-[11px] text-slate-200">
                        {metrics.topFpReasonsCautious.map((item) => (
                          <tr key={item.factor}>
                            <td className="py-1.5 pr-3 text-cyan-300">{item.factor}</td>
                            <td className="py-1.5 pl-3 text-right">{numberFmt.format(item.count)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>

            {/* 6. Download buttons */}
            <div className="flex flex-wrap items-center gap-3">
              <button
                onClick={handleDownloadResults}
                className="px-4 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-semibold flex items-center space-x-2 transition-all cursor-pointer"
              >
                <Download className="w-4 h-4" />
                <span>Download results CSV</span>
              </button>
              <button
                onClick={handleDownloadSummary}
                className="px-4 py-2.5 bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 rounded-xl text-xs font-semibold flex items-center space-x-2 transition-all cursor-pointer"
              >
                <Download className="w-4 h-4" />
                <span>Download summary CSV</span>
              </button>
            </div>
          </div>
        )}

        {/* 7. Privacy & network note */}
        <p className="text-[11px] text-slate-400 pt-2 border-t border-slate-800/80">
          All scoring runs in your browser. With short-link resolution on, short URLs are sent to this site&apos;s{' '}
          <span className="font-mono text-slate-300">/api/resolve-url</span>.
        </p>
      </div>
    </div>
  );
};
