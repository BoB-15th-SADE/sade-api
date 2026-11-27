// A paged list keeps the height of its fullest page, so the page buttons under it stay put when a later
// page has fewer rows. A new filter, search or page size (resetKey) starts over.
import { useLayoutEffect, useRef, useState, type ReactNode } from 'react';

export function StablePage({ active, resetKey, className, children }: { active: boolean; resetKey: string; className?: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const [min, setMin] = useState(0);
  const [key, setKey] = useState(resetKey);
  if (key !== resetKey) {
    setKey(resetKey);
    setMin(0);
  }
  useLayoutEffect(() => {
    if (!active || !ref.current) return;
    const height = ref.current.offsetHeight;
    if (height > min) setMin(height);
  });
  return <div ref={ref} className={className} style={active && min ? { minHeight: min } : undefined}>{children}</div>;
}
