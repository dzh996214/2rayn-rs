export const FONT_SIZES = [8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24];
export const DEFAULT_FONT_SIZE = 10;

export const FONT_SIZE_LABELS: Record<number, string> = {
  8: "迷你",
  9: "很小",
  10: "标准",
  11: "稍大",
  12: "中",
  13: "中大",
  14: "较大",
  15: "大",
  16: "特大",
  18: "超大",
  20: "极大",
  22: "巨型",
  24: "最大",
};

export const FONT_SIZE_OPTIONS = FONT_SIZES.map((n) => ({
  value: String(n),
  label: `${n}（${FONT_SIZE_LABELS[n]}）`,
}));

const STORAGE_KEY = "v2rayn.fontsize.v3";
const V2_STORAGE_KEY = "v2rayn.fontsize.v2";
const LEGACY_STORAGE_KEY = "v2rayn.fontsize";

function normalizeFontSize(n: number): number {
  if (!Number.isFinite(n)) return DEFAULT_FONT_SIZE;
  return FONT_SIZES.reduce((best, v) => (Math.abs(v - n) < Math.abs(best - n) ? v : best), DEFAULT_FONT_SIZE);
}

export function loadFontSize(): number {
  const saved = localStorage.getItem(STORAGE_KEY);
  if (saved !== null) return normalizeFontSize(Number(saved));
  const v2 = localStorage.getItem(V2_STORAGE_KEY);
  if (v2 !== null) {
    const value = Number(v2);
    // v0.14.0 shipped 12 as its default: treat a stored 12 as "not customised" and move to the new default.
    if (value === 12) return DEFAULT_FONT_SIZE;
    if (Number.isFinite(value) && value > 0) return normalizeFontSize(value);
  }
  const legacyRaw = localStorage.getItem(LEGACY_STORAGE_KEY);
  if (legacyRaw !== null) {
    const legacy = Number(legacyRaw);
    if (Number.isFinite(legacy) && legacy > 0 && legacy !== 13) return normalizeFontSize(legacy);
  }
  return DEFAULT_FONT_SIZE;
}

export function saveFontSize(n: number): void {
  localStorage.setItem(STORAGE_KEY, String(n));
  localStorage.setItem(LEGACY_STORAGE_KEY, String(n));
}
