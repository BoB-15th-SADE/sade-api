import { useLang } from '../../i18n/i18n';

export function useRedWords() {
  const { lang } = useLang();
  return (ko: string, en: string) => lang === 'ko' ? ko : en;
}
