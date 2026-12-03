// Light or dark: the choice kept in the browser, else the system setting. The `dark` class on <html> turns the colour variables.
import { useState } from 'react';
import { publicDemo } from './public-demo';

export type Theme = 'light' | 'dark';
const KEY = 'sade.theme';

function saved(): Theme | null {
  try {
    const v = localStorage.getItem(KEY);
    return v === 'dark' || v === 'light' ? v : null;
  } catch {
    return null;
  }
}

export function initialTheme(): Theme {
  return saved() ?? (publicDemo || window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
}

export function applyTheme(theme: Theme) {
  document.documentElement.classList.toggle('dark', theme === 'dark');
  document.documentElement.style.colorScheme = theme;
}

export function useTheme() {
  const [theme, set] = useState<Theme>(() => (document.documentElement.classList.contains('dark') ? 'dark' : 'light'));
  const setTheme = (next: Theme) => {
    applyTheme(next);
    try {
      localStorage.setItem(KEY, next);
    } catch {
      /* the choice lasts for this visit only */
    }
    set(next);
  };
  return { theme, setTheme };
}
