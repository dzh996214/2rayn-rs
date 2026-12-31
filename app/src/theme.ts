export interface AccentPreset {
  id: string;
  label: string;
  color: string;
}

export const ACCENT_PRESETS: AccentPreset[] = [
  { id: "blue", label: "默认蓝", color: "#0064fa" },
  { id: "green", label: "翠绿", color: "#16a34a" },
  { id: "violet", label: "紫罗兰", color: "#7c3aed" },
  { id: "amber", label: "琥珀", color: "#d97706" },
  { id: "rose", label: "玫红", color: "#e11d48" },
  { id: "teal", label: "青色", color: "#0891b2" },
];

const ACCENT_KEY = "v2rayn.accent";
const THEME_KEY = "v2rayn.theme";

export function loadThemeMode(): string {
  try {
    return localStorage.getItem(THEME_KEY) ?? "system";
  } catch {
    return "system";
  }
}

export function saveThemeMode(mode: string): void {
  try {
    localStorage.setItem(THEME_KEY, mode);
  } catch {
    /* ignore */
  }
}

export function loadAccent(): string {
  try {
    const raw = localStorage.getItem(ACCENT_KEY);
    if (raw && ACCENT_PRESETS.some((a) => a.id === raw)) return raw;
  } catch {
    /* ignore */
  }
  return "blue";
}

export function saveAccent(id: string): void {
  try {
    localStorage.setItem(ACCENT_KEY, id);
  } catch {
    /* ignore */
  }
}
