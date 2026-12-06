/**
 * Pure RFC-4180 CSV parser & writer with delimiter detection and Excel formula-injection guard.
 * Zero DOM or React dependencies.
 */

export const RESULTS_CSV_COLUMNS = [
  'url',
  'predicted_phishing_percent',
  'benign_percent',
  'f1_score_strict',
  'f1_score_cautious',
  'dataset_accuracy_strict',
  'dataset_precision_strict',
  'dataset_recall_strict',
  'original_label',
  'predicted_class',
  'outcome_strict',
  'outcome_cautious',
  'confidence',
  'conformal_prediction_set',
  'uncertainty_status',
  'out_of_distribution',
  'char_ml_probability_percent',
  'student_tree_probability_percent',
  'raw_ml_ensemble_percent',
  'entropy',
  'max_path_token_entropy',
  'vowel_ratio',
  'url_length',
  'hostname_length',
  'num_keywords',
  'num_subdomains',
  'char_ngram_score',
  'homoglyphs_count',
  'is_http_non_ssl',
  'is_ip',
  'is_punycode',
  'is_suspicious_tld',
  'has_encoded_payload',
  'consonant_cluster_anomaly',
  'has_port_obfuscation',
  'has_double_extension',
  'has_userinfo_at',
  'redirect_hop_count',
  'cross_domain_redirects',
  'protocol_downgrade',
  'domain',
  'impersonated_brand',
  'top_reasons',
  'is_shortener',
  'shortener_resolution',
  'effective_url',
  'original_label_raw',
  'row_number',
  'error',
  'detector_version'
] as const;

export function detectDelimiter(firstLine: string): ',' | ';' | '\t' {
  let inQuotes = false;
  let hasComma = false;
  let hasSemicolon = false;
  let hasTab = false;

  for (let i = 0; i < firstLine.length; i++) {
    const ch = firstLine[i];
    if (ch === '"') {
      if (inQuotes && firstLine[i + 1] === '"') {
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (!inQuotes) {
      if (ch === ',') hasComma = true;
      else if (ch === ';') hasSemicolon = true;
      else if (ch === '\t') hasTab = true;
    }
  }

  if (hasComma) return ',';
  if (hasTab) return '\t';
  if (hasSemicolon) return ';';
  return ',';
}

function extractFirstNonEmptyLine(text: string): string {
  let i = 0;
  while (i < text.length) {
    let inQuotes = false;
    const lineStart = i;
    while (i < text.length) {
      const ch = text[i];
      if (ch === '"') {
        if (inQuotes && text[i + 1] === '"') {
          i++;
        } else {
          inQuotes = !inQuotes;
        }
      } else if (!inQuotes && (ch === '\n' || ch === '\r')) {
        break;
      }
      i++;
    }
    const line = text.slice(lineStart, i);
    if (line.trim().length > 0) {
      return line;
    }
    if (text[i] === '\r' && text[i + 1] === '\n') {
      i += 2;
    } else if (i < text.length) {
      i++;
    }
  }
  return '';
}

export function parseCsv(rawText: string): string[][] {
  // Strip optional UTF-8 BOM
  const text = rawText.charCodeAt(0) === 0xfeff ? rawText.slice(1) : rawText;
  if (!text) return [];

  const firstLine = extractFirstNonEmptyLine(text);
  if (!firstLine) return [];
  const delimiter = detectDelimiter(firstLine);

  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;
  let fieldWasQuoted = false;
  let quoteOpenedRow = 1;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];

    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"' && field.length === 0) {
      inQuotes = true;
      fieldWasQuoted = true;
      quoteOpenedRow = rows.length + 1;
    } else if (ch === delimiter) {
      row.push(field);
      field = '';
      fieldWasQuoted = false;
    } else if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && text[i + 1] === '\n') {
        i++;
      }
      row.push(field);
      // Skip completely empty lines (no delimiter, no quotes, empty cell)
      if (!(row.length === 1 && row[0] === '' && !fieldWasQuoted)) {
        rows.push(row);
      }
      row = [];
      field = '';
      fieldWasQuoted = false;
    } else {
      field += ch;
    }
  }

  if (inQuotes) {
    throw new Error(`Malformed CSV: unclosed quote starting at row ${quoteOpenedRow}.`);
  }

  // Flush final row if there is trailing data or a trailing delimiter/quote
  if (field.length > 0 || row.length > 0 || fieldWasQuoted) {
    row.push(field);
    if (!(row.length === 1 && row[0] === '' && !fieldWasQuoted)) {
      rows.push(row);
    }
  }

  return rows;
}

export function escapeCsvCell(value: unknown): string {
  let str = value === null || value === undefined ? '' : String(value);

  // Guard against Excel / spreadsheet formula injection
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }

  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function toCsv(
  rows: ReadonlyArray<Record<string, unknown>>,
  columns: ReadonlyArray<string>
): string {
  const headerLine = columns.map((col) => escapeCsvCell(col)).join(',');
  const dataLines = rows.map((row) =>
    columns.map((col) => escapeCsvCell(row[col])).join(',')
  );
  // UTF-8 BOM + CRLF line endings per spec
  return '\uFEFF' + [headerLine, ...dataLines].join('\r\n') + '\r\n';
}
