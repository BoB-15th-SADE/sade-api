// The fake GET /apis/export?format=xlsx (#119): a real workbook, so the mock screen downloads a file Excel opens.
// Same layout as the backend (services/inventory_xlsx.py): tabs Summary, Priority (APIs by grade), Inventory; shaded
// header kept on top with filters, fitted widths, checks centred, counts as numbers, the grade as a coloured tag.
// A tiny ZIP writer (stored, no compression) keeps it free of libraries.
import type { ApiDetail } from '../api/types';
import { cells, COLUMNS, type Lang } from './inventoryCsv';
import { byGrade, PRIORITY_COLUMNS, PRIORITY_SHEET, priorityCells, summary, SUMMARY_SHEET, SUMMARY_WORDS } from './inventoryPriority';

const enc = new TextEncoder();
const xml = (s: string) =>
  s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;');

function col(i: number): string {
  let out = '';
  for (let n = i + 1; n > 0; n = Math.floor((n - 1) / 26)) out = String.fromCharCode(65 + ((n - 1) % 26)) + out;
  return out;
}

const wide = (s: string) => [...s].reduce((n, ch) => n + (/[ᄀ-ᇿ　-鿿가-힯＀-￯]/.test(ch) ? 2 : 1), 0);

// Style indexes into cellXfs below (the backend's numbers).
const TEXT = 0, HEADER = 1, NUMBER = 3, GRADE = 4, TITLE = 9, NOTE = 10, BOLD = 11, BOLD_NUMBER = 12;
const GRADE_STYLE: Record<string, number> = { P1: 5, P2: 6, P3: 7, P4: 8, P5: GRADE };
const CHECKS = new Set(['Code', 'Spec', 'Log']);
const NUMBERS = new Set(['Spec Differences', 'Calls', 'Calls (not in grade)']);
// A style per column from its English name.
const styles = (columns: [string, string][], grade?: string) =>
  columns.map(([h]) => (h === grade ? GRADE : CHECKS.has(h) ? 2 : NUMBERS.has(h) ? NUMBER : TEXT));
const styleOf = (s: number, v: string) => (s === GRADE ? GRADE_STYLE[v] ?? GRADE : s);

const cell = (ref: string, v: string | number | null, s: number) => {
  if (v === null || v === '') return s ? `<c r="${ref}" s="${s}"/>` : '';
  if (typeof v === 'number' || ((s === NUMBER || s === BOLD_NUMBER) && /^\d+$/.test(v))) return `<c r="${ref}" s="${s}"><v>${v}</v></c>`;
  return `<c r="${ref}" s="${s}" t="inlineStr"><is><t xml:space="preserve">${xml(v)}</t></is></c>`;
};
const colsOf = (widths: number[]) =>
  widths.map((w, i) => `<col min="${i + 1}" max="${i + 1}" width="${Math.min(Math.max(w, 8), 60)}" customWidth="1"/>`).join('');
const NS = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
const XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';

function sheet(header: string[], rows: string[][], style: number[]): string {
  const widths = header.map(h => wide(h) + 4);
  for (const r of rows) r.forEach((v, i) => (widths[i] = Math.max(widths[i]!, wide(v) + 2)));
  const head = header.map((h, i) => cell(`${col(i)}1`, h, HEADER)).join('');
  const body = rows.map((r, n) => `<row r="${n + 2}">${r.map((v, i) => cell(`${col(i)}${n + 2}`, v, styleOf(style[i]!, v))).join('')}</row>`).join('');
  const last = `${col(header.length - 1)}${rows.length + 1}`;
  return (
    `${XML}<worksheet xmlns="${NS}">` +
    `<dimension ref="A1:${last}"/><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>` +
    '<selection pane="bottomLeft" activeCell="A2" sqref="A2"/></sheetView></sheetViews><sheetFormatPr defaultRowHeight="18"/>' +
    `<cols>${colsOf(widths)}</cols><sheetData><row r="1" ht="22" customHeight="1">${head}</row>${body}</sheetData><autoFilter ref="A1:${last}"/></worksheet>`
  );
}

// Two small tables: APIs per grade, then the missing data and how many APIs it could change.
function summarySheet(rows: ApiDetail[], lang: Lang): string {
  const s = summary(rows, lang);
  const v4Words: Record<string, [string, string]> = {
    where: ['Source', '출처'], none: ['No unknown inputs', '미확인 입력 없음'],
    helps: ['API count per unknown input', '미확인 입력별 API 수'],
    highest: ['Unknown inputs are recorded for this run.', '분석 시점의 미확인 입력입니다.'],
    calls: ['Comparable call counts order APIs within a grade.', '같은 등급에서는 관측 기간이 같은 호출 수를 정렬에 사용합니다.'],
  };
  const w = (key: string) => ((s.v4 || s.v5) && v4Words[key] || SUMMARY_WORDS[key]!)[lang === 'en' ? 0 : 1];
  const lines: [string | number | null, number][][] = [
    [[w('title'), TITLE]], [],
    [[w('grade'), HEADER], [w('meaning'), HEADER], [w('apis'), HEADER]],
    ...s.grades.map(([g, meaning, n]) => [[g, GRADE_STYLE[g] ?? GRADE], [meaning, TEXT], [n, NUMBER]] as [string | number, number][]),
    [[w('total'), BOLD], [null, TEXT], [s.total, BOLD_NUMBER]], [],
    [[w('data'), HEADER], [w('where'), HEADER], [w('apis'), HEADER]],
    ...(s.data.length ? s.data.map(([tag, where, n]) => [[tag, BOLD], [where, TEXT], [n, NUMBER]] as [string | number, number][]) : [[[w('none'), NOTE]] as [string, number][]]),
    [], [[w('helps'), NOTE]], [[w('highest'), NOTE]], [[w('calls'), NOTE]],
  ];
  const body = lines.map((line, n) => `<row r="${n + 1}"${n === 0 ? ' ht="26" customHeight="1"' : ''}>` +
    line.map(([v, st], i) => cell(`${col(i)}${n + 1}`, v, st)).join('') + '</row>').join('');
  const middle = Math.max(...s.grades.map(g => wide(g[1])), ...s.data.map(d => wide(d[1])));
  const first = Math.max(wide(w('grade')), wide(w('data')), ...s.data.map(d => wide(d[0])));
  return (
    `${XML}<worksheet xmlns="${NS}"><dimension ref="A1:C${lines.length}"/>` +
    '<sheetViews><sheetView tabSelected="1" showGridLines="0" workbookViewId="0"/></sheetViews><sheetFormatPr defaultRowHeight="20"/>' +
    `<cols>${colsOf([first + 3, middle + 2, Math.max(wide(w('apis')), 8) + 4])}</cols><sheetData>${body}</sheetData></worksheet>`
  );
}

const fill = (rgb: string) => `<fill><patternFill patternType="solid"><fgColor rgb="FF${rgb}"/><bgColor indexed="64"/></patternFill></fill>`;
const xf = (num: number, font: number, fillId: number, border = 0, center = false) =>
  `<xf numFmtId="${num}" fontId="${font}" fillId="${fillId}" borderId="${border}" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">` +
  (center ? '<alignment horizontal="center" vertical="center"/>' : '<alignment vertical="center"/>') + '</xf>';

// Fonts: 0 normal, 1 bold, 2 title, 3 grey note. Fills: 2 header, 3 to 6 the grades P1 to P4.
const STYLES =
  `${XML}<styleSheet xmlns="${NS}">` +
  '<fonts count="4"><font><sz val="10"/><name val="맑은 고딕"/><family val="2"/></font><font><b/><sz val="10"/><name val="맑은 고딕"/><family val="2"/></font>' +
  '<font><b/><sz val="14"/><name val="맑은 고딕"/><family val="2"/></font><font><sz val="10"/><color rgb="FF6B7280"/><name val="맑은 고딕"/><family val="2"/></font></fonts>' +
  '<fills count="7"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>' +
  fill('EEF1F5') + fill('FBD5D5') + fill('FDE3C8') + fill('FCF1C2') + fill('DDEFE3') + '</fills>' +
  '<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border><border><left/><right/><top/><bottom style="thin"><color rgb="FFC9D1DB"/></bottom><diagonal/></border></borders>' +
  '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="13">' +
  xf(49, 0, 0) + xf(49, 1, 2, 1, true) + xf(49, 0, 0, 0, true) + xf(3, 0, 0) + xf(49, 1, 0, 0, true) +
  xf(49, 1, 3, 0, true) + xf(49, 1, 4, 0, true) + xf(49, 1, 5, 0, true) + xf(49, 1, 6, 0, true) +
  xf(49, 2, 0) + xf(49, 3, 0) + xf(49, 1, 0) + xf(3, 1, 0) +
  '</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>';

// CRC-32 for the ZIP entries.
const CRC = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (const b of data) c = CRC[(c ^ b) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function zip(files: [string, string][]): Uint8Array {
  const parts: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  let offset = 0;
  for (const [name, text] of files) {
    const nameBytes = enc.encode(name);
    const data = enc.encode(text);
    const crc = crc32(data);
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 0x04034b50, true);
    local.setUint16(4, 20, true);
    local.setUint16(6, 0x0800, true); // UTF-8 names
    local.setUint32(14, crc, true);
    local.setUint32(18, data.length, true);
    local.setUint32(22, data.length, true);
    local.setUint16(26, nameBytes.length, true);
    parts.push(new Uint8Array(local.buffer), nameBytes, data);
    const dir = new DataView(new ArrayBuffer(46));
    dir.setUint32(0, 0x02014b50, true);
    dir.setUint16(4, 20, true);
    dir.setUint16(6, 20, true);
    dir.setUint16(8, 0x0800, true);
    dir.setUint32(16, crc, true);
    dir.setUint32(20, data.length, true);
    dir.setUint32(24, data.length, true);
    dir.setUint16(28, nameBytes.length, true);
    dir.setUint32(42, offset, true);
    central.push(new Uint8Array(dir.buffer), nameBytes);
    offset += 30 + nameBytes.length + data.length;
  }
  const size = central.reduce((n, p) => n + p.length, 0);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true);
  end.setUint16(8, files.length, true);
  end.setUint16(10, files.length, true);
  end.setUint32(12, size, true);
  end.setUint32(16, offset, true);
  const all = [...parts, ...central, new Uint8Array(end.buffer)];
  const out = new Uint8Array(all.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of all) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function inventoryXlsx(rows: ApiDetail[], lang: Lang, offset: number): Uint8Array {
  const header = COLUMNS.map(c => c[lang === 'en' ? 0 : 1]);
  const pHeader = PRIORITY_COLUMNS.map(c => c[lang === 'en' ? 0 : 1]);
  const R = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
  const T = 'application/vnd.openxmlformats-officedocument.spreadsheetml';
  // Tab order: Summary, Priority, Inventory. The Inventory keeps sheet1.xml.
  const tabs: [string, string, string, number[] | null][] = [
    [SUMMARY_SHEET[lang], 'sheet3.xml', 'rId4', null],
    [PRIORITY_SHEET[lang], 'sheet2.xml', 'rId3', [pHeader.length, rows.length]],
    [lang === 'ko' ? '인벤토리' : 'Inventory', 'sheet1.xml', 'rId1', [header.length, rows.length]],
  ];
  return zip([
    ['[Content_Types].xml', `${XML}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
      '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>' +
      `<Override PartName="/xl/workbook.xml" ContentType="${T}.sheet.main+xml"/>` +
      tabs.map(([, f]) => `<Override PartName="/xl/worksheets/${f}" ContentType="${T}.worksheet+xml"/>`).join('') +
      `<Override PartName="/xl/styles.xml" ContentType="${T}.styles+xml"/></Types>`],
    ['_rels/.rels', `${XML}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="${R}/officeDocument" Target="xl/workbook.xml"/></Relationships>`],
    ['xl/workbook.xml', `${XML}<workbook xmlns="${NS}" xmlns:r="${R}"><bookViews><workbookView activeTab="0"/></bookViews><sheets>` +
      tabs.map(([name, , rid], n) => `<sheet name="${xml(name)}" sheetId="${n + 1}" r:id="${rid}"/>`).join('') + '</sheets><definedNames>' +
      tabs.map(([name, , , size], i) => (size ? `<definedName name="_xlnm._FilterDatabase" localSheetId="${i}" hidden="1">'${xml(name)}'!$A$1:$${col(size[0]! - 1)}$${size[1]! + 1}</definedName>` : '')).join('') +
      '</definedNames></workbook>'],
    ['xl/_rels/workbook.xml.rels', `${XML}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
      tabs.map(([, f, rid]) => `<Relationship Id="${rid}" Type="${R}/worksheet" Target="worksheets/${f}"/>`).join('') +
      `<Relationship Id="rId2" Type="${R}/styles" Target="styles.xml"/></Relationships>`],
    ['xl/styles.xml', STYLES],
    // The Inventory sheet's file comes first in the ZIP; the workbook opens on the Summary.
    ['xl/worksheets/sheet1.xml', sheet(header, rows.map(a => cells(a, lang, offset)), styles(COLUMNS))],
    ['xl/worksheets/sheet2.xml', sheet(pHeader, byGrade(rows).map(a => priorityCells(a, lang)), styles(PRIORITY_COLUMNS, 'Priority'))],
    ['xl/worksheets/sheet3.xml', summarySheet(rows, lang)],
  ]);
}

export const XLSX_TYPE = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
