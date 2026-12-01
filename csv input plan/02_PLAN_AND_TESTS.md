# Batch URL Tester — Implementation Plan and Verification

## 1. Files

### Create
| File | Purpose |
|---|---|
| `src/engine/batch/csv.ts` | Pure functions: `parseCsv(text)`, `detectDelimiter(firstLine)`, `toCsv(rows, columns)`, `escapeCsvCell(value)` (with the formula-injection guard) |
| `src/engine/batch/labels.ts` | `normaliseLabel(raw): 'benign' \| 'phishing' \| 'unknown'`, `detectColumns(headers, firstRow)` |
| `src/engine/batch/metrics.ts` | `outcome(label, predictedClass, rule)`, `computeMetrics(rows)` → strict/cautious confusion matrices, ratios (`null` when the denominator is 0), histogram, top-N tables |
| `src/engine/batch/runBatch.ts` | `runBatch(rows, options, onProgress, signal)`: chunked scoring with `analyzeUrlClient`, optional resolution via `resolveUrlViaApi` with concurrency 4, cancel through `AbortSignal` |
| `src/engine/batch/types.ts` | Shared types (`BatchInputRow`, `BatchResultRow`, `BatchMetrics`, `BatchOptions`) |
| `src/components/BatchTestPanel.tsx` | The UI described in `01_SPEC.md` §7 |
| `src/vite-env.d.ts` | Only if missing: `/// <reference types="vite/client" />` and `declare const __GIT_COMMIT__: string;` |
| `scripts/verify_batch_tester.ts` | Self-check script (§3), runnable with `npx tsx scripts/verify_batch_tester.ts` |
| `tests/fixtures/batch_tester/*.csv` | Small fixture files (§3) |

Everything under `src/engine/batch/` must be **pure TypeScript with no React and no DOM**
(except `runBatch.ts`, which may use `setTimeout`/`fetch` through the existing `resolveUrlViaApi`).
That way the same logic can later run in a Node command-line script.

### Edit (minimal, additive only)
| File | Change |
|---|---|
| `src/App.tsx` | Add `'batch'` to the `activeTab` union type; render `<BatchTestPanel />` when `activeTab === 'batch'`. Nothing else. |
| `src/components/Header.tsx` | Add `'batch'` to the two tab union types (lines ~6–7) and one tab button "Batch Test" (icon `FileSpreadsheet` from lucide-react), copying the existing button markup/style exactly. |
| `vite.config.ts` | Add a `define: { __GIT_COMMIT__: JSON.stringify(commit) }` entry computed as in `01_SPEC.md` §6. Do not touch the existing plugins or server settings. |

Nothing else may be changed.

## 2. Step order (stop and report if any step fails)
1. `git branch --show-current` → must NOT be `main`.
2. Baseline: run `npm run lint` and `npm run build`; save the outputs.
3. Create `types.ts`, `csv.ts`, `labels.ts`, `metrics.ts` and the fixtures, then `scripts/verify_batch_tester.ts`. Run it until all checks pass.
4. Create `runBatch.ts`. Add its checks to the verify script (AT-4).
5. Create `BatchTestPanel.tsx`.
6. Make the three small edits (`App.tsx`, `Header.tsx`, `vite.config.ts`) and add `vite-env.d.ts` if needed.
7. Run `npm run lint`, `npm run build`, `npx tsx scripts/verify_batch_tester.ts`. Compare with the baseline: no new errors.
8. Run `npm run dev` and do the manual checks in §4.
9. Report as described in `00_README_AGENT.md`.

Implementation notes:
- `analyzeUrlClient` is synchronous and fast; 1,000 rows should take well under 5 seconds with resolution off.
- When running Node scripts, import with the explicit `.ts` extension if needed (tsconfig has `allowImportingTsExtensions`).
- Use `Intl.NumberFormat` or `toFixed` for display; keep raw numbers in the CSV (`42.1`, not `42.1%`), but
  ratios in the summary CSV as percentages with 2 decimals (`8.74%`) or `N/A`.
- Hostname extraction for `domain`: reuse `parseURL()` exported from `urlDetector.ts` (import only).

## 3. Automated checks (`scripts/verify_batch_tester.ts`)
Plain `node:assert` checks, no test framework. Print `PASS <name>` / `FAIL <name>` and exit code 1 on any failure.

Fixtures to create in `tests/fixtures/batch_tester/`:

**`labelled_small.csv`**
```
url,label
https://www.google.com/,benign
https://www.rmit.edu.au/,0
http://paypa1-account-verification-alert.com/login.php?cmd=verify,phishing
http://192.168.1.100/admin/secure_login.php?dest=dashboard,1
"https://example.com/search?q=a,b",Legitimate
,benign
```

**`unlabelled_no_header.csv`** (no header row, CRLF line endings, starts with a UTF-8 BOM)
```
www.bbc.co.uk/news
bit.ly/3QK8239
```

**`hostile.csv`**
```
url,label
=HYPERLINK("http://evil.example"),phishing
@SUM(1+1),phishing
```

Checks:
- **AT-1 CSV parsing:** `labelled_small.csv` → 6 data rows; row 5 URL is exactly `https://example.com/search?q=a,b`; row 6 URL is empty. The BOM and CRLF file parse to 2 rows with no header detected.
- **AT-2 Labels:** `normaliseLabel` maps `"0"`, `"Legitimate"`, `" benign "`, `"beningn"` → benign; `"1"`, `"PHISHING"`, `"malicious"` → phishing; `""`, `"maybe"` → unknown.
- **AT-3 Metrics on a hand-made array** (do not call the detector):
  rows with (label, class) = (benign, legitimate)×3, (benign, uncertain)×1, (benign, malicious)×1,
  (phishing, malicious)×2, (phishing, uncertain)×1, (phishing, legitimate)×1, (unknown, malicious)×1.
  Expected **strict**: TP 2, FP 1, TN 4, FN 2 → FPR 20.00%, recall 50.00%, precision 66.67%.
  Expected **cautious**: TP 3, FP 2, TN 3, FN 1 → FPR 40.00%, recall 75.00%, precision 60.00%.
  The unknown row is excluded. A file with only benign rows → recall `null`/"N/A", not 0.
- **AT-4 runBatch:** score `labelled_small.csv` with resolution OFF. The two phishing rows have
  `predicted_class === "malicious"`; `https://www.google.com/` is `legitimate`; the empty row has `error === "empty_url"`;
  `shortener_resolution === "off"` everywhere; output order equals input order.
- **AT-6 CSV writing:** `escapeCsvCell('=HYPERLINK("x")')` starts with `'` and has its quotes doubled;
  a URL containing a comma is wrapped in quotes; the output starts with `﻿` and uses `\r\n`;
  re-parsing the written CSV with `parseCsv` returns the same URL values.

## 4. Manual checks (`npm run dev`, then open http://localhost:3000)
- **AT-5 Real file:** import the user's `benignurls.csv` (515 URLs, `url` column only), set the default label to
  **Benign**, resolution **OFF**, and run. Expected with the current detector (commit `6ebf8e9`):
  **legitimate 470, uncertain 45, malicious 0** → strict FPR 0.00%, cautious FPR 8.74%, recall N/A.
  The top cautious-FP domains should include `bit.ly` and `rebrand.ly`; the top reason `unresolved_shortener`.
  (If the user's file differs slightly from the 515-row reference, counts may differ a little. Report the actual numbers.)
- Download both CSVs, open them in Excel: columns are in the §3 order of `01_SPEC.md`, text displays correctly,
  `hostile.csv` cells show as text (not formulas).
- Picking an `.xlsx` shows the "Save As CSV UTF-8" message.
- Cancel mid-run on a large file (duplicate rows to about 5,000): partial results are downloadable, and the UI never freezes.
- Every other tab (Scanner, Adversarial Lab, Benchmarks, QR, Mobile Simulator) still works exactly as before.
- `git status` shows **only** the files listed in §1.
