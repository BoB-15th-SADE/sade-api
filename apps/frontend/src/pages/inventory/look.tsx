import type { ReactNode } from 'react';
import { Hint } from '../../components/values';
import { useInventoryT } from './words';
import { cn } from '@/lib/utils';
import { ANALYSIS_LOOK, DASH, listLook, lookClass, SOURCE_CLASS, type Look } from './display';
import { analysisState } from '../../api/analysis';
import type { ApiListItem, Sources } from '../../api/types';
import { SOURCES } from '../../api/types';

const SOURCE_WORD = { code: 'Code', spec: 'Spec', log: 'Log' } as const;

// Where an API or a field was found, as the coloured source badges of the Inventory list (found ones only).
export function SourceBadges({ sources }: { sources: Sources }) {
  const t = useInventoryT();
  return (
    <span className="inline-flex flex-wrap gap-1" data-sources="">
      {SOURCES.filter(s => sources[s]).map(s => (
        <span key={s} className={SOURCE_CLASS[s]}>
          {t(SOURCE_WORD[s])}
        </span>
      ))}
    </span>
  );
}

export function AnalysisStatus({ api }: { api: ApiListItem }) {
  return <LookText look={ANALYSIS_LOOK[analysisState(api)]} className="text-xs" />;
}

// A value in its look. The dash is never translated; its reason shows on hover. Inventory words (words.ts).
export function LookText({ look, className }: { look: Look; className?: string }) {
  const t = useInventoryT();
  const text = look.text === DASH ? DASH : t(look.text);
  const span = <span className={cn(lookClass(look), className)}>{text}</span>;
  return look.hint ? <Hint hint={t(look.hint)}>{span}</Hint> : span;
}

// A Sensitive label: the red badge, same shape as the Public badge.
export function LabelTag({ children }: { children: ReactNode }) {
  return <span className="inline-block rounded-sm bg-danger-bg px-1.5 py-px font-mono text-[12.5px] text-danger">{children}</span>;
}

// "+N" for values left out, all of them on hover.
export function More({ n, all }: { n: number; all: string[] }) {
  if (!n) return null;
  return (
    <Hint hint={all.join(', ')}>
      <span className="text-[13px] text-muted-foreground tabular-nums">+{n}</span>
    </Hint>
  );
}

// A list cell: the value in its look (normal values in quiet grey).
export function ListLook({ look }: { look: Look }) {
  const shown = listLook(look);
  return shown && <LookText look={shown} />;
}

