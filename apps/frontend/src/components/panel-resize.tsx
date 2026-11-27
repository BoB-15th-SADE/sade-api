// A details panel's width (Flows, Inventory). The handle on its left edge drags it; arrow keys move it
// in steps. Each screen keeps its own width per browser, so the panel opens as the user left it.
import { useCallback, useRef, useState, type KeyboardEvent, type PointerEvent } from 'react';
import { useT } from '../i18n/i18n';
import { cn } from '@/lib/utils';

export interface WidthLimits {
  min: number;
  max: number;
  initial: number;
  step: number;
}
export const PANEL_WIDTH: WidthLimits = { min: 320, max: 760, initial: 400, step: 24 };

const clamp = (w: number, l: WidthLimits) => Math.round(Math.min(l.max, Math.max(l.min, w)));

function storedWidth(key: string, l: WidthLimits): number {
  try {
    const n = Number(localStorage.getItem(key));
    return n ? clamp(n, l) : l.initial;
  } catch {
    return l.initial;
  }
}

// key: where this screen keeps its width, e.g. 'sade.flows.panelWidth'.
export function usePanelWidth(key: string, limits: WidthLimits = PANEL_WIDTH) {
  const [width, setState] = useState(() => storedWidth(key, limits));
  const setWidth = useCallback(
    (w: number) => {
      const next = clamp(w, limits);
      setState(next);
      try {
        localStorage.setItem(key, String(next));
      } catch {
        // storage blocked: the width lasts for this page only
      }
    },
    [key, limits],
  );
  return [width, setWidth] as const;
}

const KEY_STEP: Record<string, (w: number, l: WidthLimits) => number> = {
  ArrowLeft: (w, l) => w + l.step,
  ArrowRight: (w, l) => w - l.step,
  Home: (_, l) => l.max,
  End: (_, l) => l.min,
};

export function PanelResizer({ width, onWidth, limits = PANEL_WIDTH }: { width: number; onWidth: (w: number) => void; limits?: WidthLimits }) {
  const t = useT();
  const start = useRef<{ x: number; width: number } | null>(null);
  const [dragging, setDragging] = useState(false);
  const end = () => {
    start.current = null;
    setDragging(false);
  };
  return (
    <div
      role="separator"
      aria-orientation="vertical"
      aria-label={t('Resize details panel')}
      aria-valuemin={limits.min}
      aria-valuemax={limits.max}
      aria-valuenow={width}
      tabIndex={0}
      data-dragging={dragging || undefined}
      className="group absolute inset-y-0 -left-2 z-10 flex w-4 cursor-col-resize touch-none items-center justify-center outline-none max-[1000px]:hidden"
      onPointerDown={(e: PointerEvent<HTMLDivElement>) => {
        e.preventDefault();
        e.currentTarget.setPointerCapture(e.pointerId);
        start.current = { x: e.clientX, width };
        setDragging(true);
      }}
      onPointerMove={e => {
        if (start.current) onWidth(start.current.width + start.current.x - e.clientX);
      }}
      onPointerUp={end}
      onPointerCancel={end}
      onKeyDown={(e: KeyboardEvent<HTMLDivElement>) => {
        const step = KEY_STEP[e.key];
        if (!step) return;
        e.preventDefault();
        onWidth(step(width, limits));
      }}
    >
      <span
        className={cn(
          'absolute inset-y-0 left-1/2 w-0.5 -translate-x-1/2 bg-transparent transition-colors',
          'group-hover:bg-primary/40 group-focus-visible:bg-primary group-data-[dragging]:bg-primary',
        )}
      />
      <span
        className={cn(
          'relative h-10 w-2 rounded-full border border-input bg-card shadow-card transition-colors',
          'group-hover:border-primary/50 group-focus-visible:border-primary group-data-[dragging]:border-primary group-data-[dragging]:bg-primary',
        )}
      />
    </div>
  );
}
