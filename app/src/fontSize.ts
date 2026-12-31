export const FONT_SIZES = [10, 11, 12, 13, 14, 15, 16, 18];
export const DEFAULT_FONT_SIZE = 12;

export const FONT_SIZE_LABELS: Record<number, string> = {
  10: "迷你",
  11: "小",
  12: "标准",
  13: "中",
  14: "较大",
  15: "大",
  16: "特大",
  18: "超大",
};

export const FONT_SIZE_OPTIONS = FONT_SIZES.map((n) => ({
  value: String(n),
  label: `${n}（${FONT_SIZE_LABELS[n]}）`,
}));

const STORAGE_KEY = "v2rayn.fontsize.v2";
const LEGACY_STORAGE_KEY = "v2rayn.fontsize";

function normalizeFontSize(n: number): number {
  if (!Number.isFinite(n)) return DEFAULT_FONT_SIZE;
  return FONT_SIZES.reduce((best, v) => (Math.abs(v - n) < Math.abs(best - n) ? v : best), DEFAULT_FONT_SIZE);
}

export function loadFontSize(): number {
  const saved = localStorage.getItem(STORAGE_KEY);
  if (saved !== null) return normalizeFontSize(Number(saved));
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
