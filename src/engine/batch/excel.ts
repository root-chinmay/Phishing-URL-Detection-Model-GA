/**
 * Client-side Excel (.xlsx / .xls / .xlsm / .xlsb / .ods) workbook parser.
 * Dynamically loads SheetJS (`xlsx`) only when a spreadsheet file is imported.
 */

export const EXCEL_EXTENSIONS = ['.xlsx', '.xls', '.xlsm', '.xlsb', '.ods'] as const;

export function isExcelFilename(filename: string): boolean {
  const lower = filename.trim().toLowerCase();
  return EXCEL_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function stripDatasetExtension(filename: string): string {
  return filename.replace(/\.(csv|xlsx|xls|xlsm|xlsb|ods)$/i, '') || 'batch';
}

export interface ParsedExcelWorkbook {
  sheetNames: string[];
  sheets: Record<string, string[][]>;
  defaultSheet: string;
}

function normalizeSheetRows(rawRows: unknown[][]): string[][] {
  const cleaned: string[][] = [];
  for (const rawRow of rawRows) {
    if (!Array.isArray(rawRow)) continue;
    const cells = rawRow.map((cell) =>
      cell === null || cell === undefined ? '' : String(cell)
    );
    // Drop trailing completely-empty cells per row
    let end = cells.length;
    while (end > 0 && cells[end - 1].trim() === '') {
      end--;
    }
    const trimmedRow = cells.slice(0, end);
    const hasContent = trimmedRow.some((c) => c.trim() !== '');
    if (!hasContent && cleaned.length === 0) {
      // Skip leading blank rows before header/first data row
      continue;
    }
    if (hasContent) {
      cleaned.push(trimmedRow);
    }
  }
  return cleaned;
}

export async function parseExcelBuffer(
  buffer: ArrayBuffer
): Promise<ParsedExcelWorkbook> {
  const XLSX = await import('xlsx');
  const workbook = XLSX.read(buffer, { type: 'array' });

  if (!workbook.SheetNames || workbook.SheetNames.length === 0) {
    throw new Error('The selected Excel workbook has no sheets.');
  }

  const sheets: Record<string, string[][]> = {};
  const nonEmptySheets: string[] = [];

  for (const name of workbook.SheetNames) {
    const ws = workbook.Sheets[name];
    if (!ws) continue;
    const rawRows = XLSX.utils.sheet_to_json<unknown[]>(ws, {
      header: 1,
      raw: false,
      defval: ''
    });
    const rows = normalizeSheetRows(rawRows);
    sheets[name] = rows;
    if (rows.length > 0) {
      nonEmptySheets.push(name);
    }
  }

  if (nonEmptySheets.length === 0) {
    throw new Error('No data rows found in any sheet of this Excel workbook.');
  }

  return {
    sheetNames: workbook.SheetNames,
    sheets,
    defaultSheet: nonEmptySheets[0]
  };
}
