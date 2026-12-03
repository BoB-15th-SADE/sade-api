// English / 한국어. Screens are written in English; t() looks the English text up in the Korean dictionary.
// ko.json is the dashboard's original Korean dictionary. ko.extra.json holds text new in v1.
// Rules carried over from the old i18n.js: `keep` stays English (menus, product names),
// `exact` is a whole-string match, `patterns` are regexes where $1 copies a group and $t1 copies it translated,
// `nouns` turns "3 services" into "서비스 3개".
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { isPublicDemo } from '../lib/public-demo';
import ko from './ko.json';
import koExtra from './ko.extra.json';

export type Lang = 'en' | 'ko';
const STORAGE_KEY = 'sade.lang';

interface Dict {
  keep: Set<string>;
  exact: Map<string, string>;
  patterns: [RegExp, string][];
}

function compile(): Dict {
  const patterns: [RegExp, string][] = [...ko.patterns, ...koExtra.patterns].map(([re, to]) => [new RegExp(re!), to!]);
  for (const [en, k] of Object.entries(ko.nouns)) {
    const esc = en.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    patterns.push([new RegExp(`^([\\d,]+) ${esc}(?:s|es)?$`), `${k} $1개`]);
  }
  return {
    keep: new Set([...ko.keep, ...koExtra.keep]),
    exact: new Map<string, string>([...Object.entries(ko.exact), ...Object.entries(koExtra.exact as Record<string, string>)]),
    patterns,
  };
}

let dict: Dict | null = null;

// Korean for an English string, or null when the dictionary has none.
export function translate(text: string): string | null {
  dict ??= compile();
  const t = text.replace(/\s+/g, ' ').trim();
  if (!t || !/[A-Za-z]/.test(t) || dict.keep.has(t)) return null;
  const exact = dict.exact.get(t);
  if (exact != null) return exact;
  for (const [re, to] of dict.patterns) {
    const m = t.match(re);
    if (!m) continue;
    return to.replace(/\$(t?)(\d)/g, (_, tr: string, n: string) => {
      const v = m[Number(n)] ?? '';
      return tr ? (translate(v) ?? v) : v;
    });
  }
  return null;
}

export type Vars = Record<string, string | number>;
export type T = (en: string, vars?: Vars) => string;

const fill = (s: string, vars?: Vars) =>
  vars ? s.replace(/\{(\w+)\}/g, (all, k: string) => (k in vars ? String(vars[k]) : all)) : s;

// Templates like "Showing {count} APIs" are looked up before filling; the filled text is tried next.
export function localize(lang: Lang, en: string, vars?: Vars): string {
  if (lang === 'en') return fill(en, vars);
  const byTemplate = translate(en);
  if (byTemplate != null) return fill(byTemplate, vars);
  const filled = fill(en, vars);
  return translate(filled) ?? filled;
}

function storedLang(): Lang {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === 'ko' || saved === 'en') return saved;
  } catch {
    // Storage is unavailable on this visit.
  }
  return isPublicDemo() ? 'ko' : 'en';
}

interface LangContextValue {
  lang: Lang;
  setLang: (lang: Lang) => void;
  t: T;
}

const LangContext = createContext<LangContextValue | null>(null);

export function LangProvider({ children, initial }: { children: ReactNode; initial?: Lang }) {
  const [lang, setLangState] = useState<Lang>(() => initial ?? storedLang());
  useEffect(() => { document.documentElement.lang = lang; }, [lang]);
  const setLang = useCallback((next: Lang) => {
    setLangState(next);
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // storage blocked: the choice lasts for this page only
    }
  }, []);
  const value = useMemo<LangContextValue>(() => ({ lang, setLang, t: (en, vars) => localize(lang, en, vars) }), [lang, setLang]);
  return <LangContext.Provider value={value}>{children}</LangContext.Provider>;
}

// A screen's own Korean words, looked up before the shared dictionary for everything rendered inside, shared
// components (tags, pager, empty states) included. The shared dictionary keeps many terms English for the other
// screens (ko-glossary.md); a screen that reads them in Korean lists them here. Keys are the English templates.
export function LangScope({ words, children }: { words: Readonly<Record<string, string>>; children: ReactNode }) {
  const parent = useLang();
  const value = useMemo<LangContextValue>(() => {
    if (parent.lang !== 'ko') return parent;
    const t: T = (en, vars) => {
      const key = en.replace(/\s+/g, ' ').trim();
      const own = words[key] ?? words[fill(key, vars)];
      return own != null ? fill(own, vars) : parent.t(en, vars);
    };
    return { ...parent, t };
  }, [parent, words]);
  return <LangContext.Provider value={value}>{children}</LangContext.Provider>;
}

export function useLang(): LangContextValue {
  const ctx = useContext(LangContext);
  if (!ctx) throw new Error('useLang needs <LangProvider>');
  return ctx;
}

export const useT = (): T => useLang().t;
