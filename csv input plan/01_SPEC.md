# Batch URL Tester — Functional Specification

## 1. Input file

### 1.1 Accepted format
- `.csv` files only (UTF-8; tolerate a leading BOM `﻿`; tolerate `\r\n` or `\n` line endings).
- Excel files are out of scope. If the user picks `.xlsx`/`.xls`, show:
  *"Excel files aren't supported. In Excel use File → Save As → CSV UTF-8, then import that file."*
- Max 20,000 data rows. Beyond that, show an error and do not process.
- Delimiter: comma. If the header row contains no comma but contains `;` or a tab, use that instead.
- Must handle RFC-4180 quoting: fields in double quotes, commas inside quotes, `""` as an escaped quote.
- Skip completely empty lines.

### 1.2 Header detection
- **URL column:** the first header whose trimmed, lower-cased name is one of
  `url`, `urls`, `link`, `links`, `website`, `domain`. If none matches, use the first column.
- **Label column (optional):** the first header (case-insensitive, trimmed) among
  `label`, `tag`, `type`, `class`, `category`, `status`, `target`, `result`, `original_label`.
- If the file has **no header row** (the first cell looks like a URL, e.g. contains `.` and no spaces,
  and is not one of the URL header names), treat row 1 as data and column 1 as the URL.
- After parsing, show a small preview (first 5 rows) and let the user **override** the URL column and
  label column from two dropdowns (label dropdown includes "— none —").

### 1.3 Default label when there is no label column
Show a selector: **"Label for all rows in this file: Benign / Phishing / Unknown"** (default: Unknown).
This is needed because test files are often single-class (e.g. a file of 515 expected-benign URLs
with only a `url` column).

### 1.4 Label normalisation
Map the raw label (trimmed, lower-cased) to one of `benign | phishing | unknown`:

| Normalised | Raw values |
|---|---|
| `benign` | `0`, `benign`, `beningn`, `legitimate`, `legit`, `safe`, `good`, `clean`, `ham`, `negative` |
| `phishing` | `1`, `phishing`, `phish`, `malicious`, `bad`, `malware`, `scam`, `fraud`, `positive`, `suspicious` |
| `unknown` | empty, or anything else |

Keep the raw value in the output column `original_label_raw` so nothing is lost.

### 1.5 URL handling
- Pass each URL to the detector **exactly as written in the file, only `.trim()`-ed**. Do NOT add
  `https://`, lower-case it, or change it in any other way. The live Scanner tab passes the user's
  input as typed, and we must measure the same behaviour.
- Rows with an empty URL: keep them in the output with `error = "empty_url"`, no prediction, and
  exclude them from metrics.
- If `analyzeUrlClient()` throws, catch it and record `error = "<message>"`. Never stop the whole batch.

## 2. Scoring

- For each row call `analyzeUrlClient(url)` (no message text).
- **Option: "Resolve short links (slower; matches the live Scanner; depends on network)"**,
  default **OFF**.
  - OFF: score as-is. Record `shortener_resolution` = `off`.
  - ON: for rows where `isShortenerOrRedirectUrl(url)` is true, call `resolveUrlViaApi(url)`
    (existing function, unchanged) with **at most 4 requests in flight at once**; if the result is non-null,
    re-score with `analyzeUrlClient(url, undefined, redirectInfo)`. Record `resolved` or `failed`.
    For non-shortener rows record `n/a`.
- Process in chunks (e.g. 200 rows), yielding to the browser between chunks (`await new Promise(r => setTimeout(r, 0))`)
  so the UI stays responsive. Show a progress bar: `Scored 1,200 / 5,000`.
- Provide a **Cancel** button. On cancel, keep the rows scored so far and allow download of those.

## 3. Results CSV (download 1)

Filename: `batch_results_<input-file-name-without-ext>_<YYYYMMDD-HHmm>.csv`

Columns, **in this order** (first three are the ones the user asked for):

| # | Column | Content |
|---|---|---|
| 1 | `url` | URL exactly as in the input file (trimmed) |
| 2 | `original_label` | `benign` / `phishing` / `unknown` (after normalisation or default label) |
| 3 | `predicted_phishing_percent` | `result.risk_percentage` (one decimal place, e.g. `42.1`) |
| 4 | `predicted_class` | `result.classification` (`legitimate` / `uncertain` / `malicious`) |
| 5 | `outcome_strict` | TP / FP / TN / FN, or `NA` if the label is unknown or error (see §4) |
| 6 | `outcome_cautious` | TP / FP / TN / FN / `NA` (see §4) |
| 7 | `confidence` | `result.prediction_confidence` |
| 8 | `domain` | hostname of `result.effective_url` (lower-case, strip leading `www.`) |
| 9 | `impersonated_brand` | `result.features.impersonated_brand` or empty |
| 10 | `top_reasons` | `result.top_reasons.map(r => r.factor).join(" \| ")` |
| 11 | `is_shortener` | `result.features.is_shortener` (true/false) |
| 12 | `shortener_resolution` | `off` / `resolved` / `failed` / `n/a` |
| 13 | `effective_url` | `result.effective_url` |
| 14 | `original_label_raw` | raw label text from the file (empty if none) |
| 15 | `row_number` | 1-based data-row number in the input file |
| 16 | `error` | empty, or error text |
| 17 | `detector_version` | build commit (see §6) |

CSV writing rules:
- Start the file with a UTF-8 BOM (`﻿`) so Excel shows text correctly; use `\r\n` line endings.
- Quote a field if it contains `,` `"` `\r` or `\n`; escape `"` as `""`.
- **Spreadsheet-formula-injection guard:** if a cell's text starts with `=`, `+`, `-`, `@`, tab or carriage return,
  prefix it with a single quote `'`. (Test files may contain hostile URLs; opening them in Excel must be safe.)
- Keep input row order.

## 4. Metrics

Positive class = phishing. Only rows with `original_label` ∈ {benign, phishing} and no error count.

Two decision rules, both always reported:
- **Strict:** predicted phishing ⇔ `predicted_class === "malicious"`.
- **Cautious:** predicted phishing ⇔ `predicted_class` is `"malicious"` **or** `"uncertain"`.

For each rule compute: TP, FP, TN, FN, and
- FPR = FP / (FP + TN)
- Recall (TPR) = TP / (TP + FN)
- Precision = TP / (TP + FP)
- F1 = 2·P·R / (P + R)
- Accuracy = (TP + TN) / total labelled
- Specificity = TN / (TN + FP)

If a denominator is 0 → show `N/A` (never `0` or `NaN`). Show percentages with 2 decimals.

Also compute:
- counts by `predicted_class` (all rows, labelled or not)
- risk-score distribution: count of rows in bins 0–10, 10–20, …, 90–100 (bin includes lower bound)
- mean and median `predicted_phishing_percent`
- **Top 15 domains among false positives (cautious rule)**: domain, count, mean risk
- **Top 15 reasons among false positives (cautious rule)**: `top_reasons` factor, count
- **Top 15 domains among false negatives (strict rule)**: domain, count, mean risk
- number of unique domains, number of duplicate URLs (exact string repeats)

## 5. Summary CSV (download 2)

Filename: `batch_summary_<input-name>_<YYYYMMDD-HHmm>.csv`. Long format, three columns: `section,metric,value`.
Example rows:
```
section,metric,value
run,input_file,benignurls.csv
run,detector_version,6ebf8e9
run,shortener_resolution,off
run,total_rows,515
run,labelled_rows,515
class_counts,legitimate,470
class_counts,uncertain,45
class_counts,malicious,0
strict,FP,0
strict,FPR,0.00%
strict,recall,N/A
cautious,FP,45
cautious,FPR,8.74%
fp_domains_cautious,bit.ly,"18 (mean risk 42.1)"
fp_reasons_cautious,unresolved_shortener,38
```

## 6. Detector version
Add a build-time constant `__GIT_COMMIT__` (short SHA) in `vite.config.ts` via `define`:
`process.env.VERCEL_GIT_COMMIT_SHA` (first 7 chars) if set; otherwise try `git rev-parse --short HEAD`
inside a try/catch; otherwise `"unknown"`. Declare it in `src/vite-env.d.ts` (create it if missing):
`declare const __GIT_COMMIT__: string;`. Show it in the panel ("Detector build: 6ebf8e9").
This lets us compare results across versions of the detector.

## 7. UI (new tab "Batch Test")
Top to bottom, inside one card matching existing styling:
1. Title "Batch URL Test" + one-line description.
2. File picker (button + drag-and-drop zone), accepted `.csv`.
3. After load: file name, row count, detected URL column, detected label column, 5-row preview table,
   column override dropdowns, default-label selector (only if no label column), shortener-resolution checkbox.
4. **Run test** button (disabled until a file is loaded). While running: progress bar, Cancel button.
5. After run: metric cards. Strict and Cautious side by side: FPR, Recall, Precision, F1, plus TP/FP/TN/FN.
   Then class counts, the risk histogram (simple Tailwind bars, no chart library), the top-FP-domains table,
   and the top-FP-reasons table.
6. Buttons **Download results CSV** and **Download summary CSV** (via `Blob` + `URL.createObjectURL`;
   revoke the object URL after the click).
7. A small note: "All scoring runs in your browser. With short-link resolution on, short URLs are sent
   to this site's /api/resolve-url."

No data is uploaded or stored anywhere. Do not use localStorage for results.
