/**
 * UI i18n: Portuguese original strings are the keys; runtime language is
 * detected from localStorage override > navigator.languages, defaulting to
 * English. `t()` is evaluated at Lit render time; switching language persists
 * the choice and reloads the page so every template re-renders with it.
 */

import { EN, ZH } from "./i18n-dict.js";

export type UiLang = "pt" | "en" | "zh-CN";

const STORAGE_KEY = "omp:ui-lang";

const UI_LANGS: readonly UiLang[] = ["pt", "en", "zh-CN"];

export function detectUiLang(): UiLang {
 try {
  const saved = localStorage.getItem(STORAGE_KEY);
  if (saved && (UI_LANGS as readonly string[]).includes(saved)) return saved as UiLang;
 } catch { /* private mode */ }
 const candidates = typeof navigator !== "undefined"
  ? (navigator.languages && navigator.languages.length > 0 ? navigator.languages : [navigator.language])
  : [];
 for (const candidate of candidates) {
  const lower = (candidate ?? "").toLowerCase();
  if (lower.startsWith("zh")) return "zh-CN";
  if (lower.startsWith("pt")) return "pt";
  if (lower.startsWith("en")) return "en";
 }
 return "en";
}

let currentLang: UiLang | undefined;

export function uiLang(): UiLang {
 currentLang ??= detectUiLang();
 return currentLang;
}

/** Persist the choice and reload so every Lit template re-renders with it. */
export function setUiLang(lang: UiLang): void {
 try { localStorage.setItem(STORAGE_KEY, lang); } catch { /* private mode */ }
 currentLang = lang;
 if (typeof location !== "undefined") location.reload();
}

const en = new Map<string, string>(Object.entries(EN));
const zhCN = new Map<string, string>(Object.entries(ZH));

/** Translate a Portuguese source string into the active UI language.
 *  Lookup is by trimmed key: multiline template text nodes collapse to one entry. */
export function t(pt: string): string {
 const lang = uiLang();
 if (lang === "pt") return pt;
 const key = pt.trim();
 if (key === "") return pt;
 const dict = lang === "zh-CN" ? zhCN : en;
 return dict.get(key) ?? (lang === "zh-CN" ? (en.get(key) ?? pt) : pt);
}

/** Exposed for the settings language picker. */
export const UI_LANGUAGES: readonly { id: UiLang; label: string }[] = [
 { id: "zh-CN", label: "简体中文" },
 { id: "en", label: "English" },
 { id: "pt", label: "Português" },
];
