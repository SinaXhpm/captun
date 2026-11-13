/**
 * One CSV field. Quoted when it holds a comma, quote or line break; and a
 * text that starts like a formula (= + - @, a tab or a return) gets a ' in
 * front, so a device's name, which the device itself picks, can never run as
 * a formula in a spreadsheet.
 */
export function csvField(value: string | number): string {
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : "";
  let text = value;
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

/**
 * Rows as a CSV file's text: comma-separated, a line break between rows as
 * spreadsheets expect, and a byte-order mark so Excel reads names in any
 * script (Persian, Chinese…) as UTF-8.
 */
export function csvText(rows: (string | number)[][]): string {
  return `\uFEFF${rows.map((row) => row.map(csvField).join(",")).join("\r\n")}\r\n`;
}
