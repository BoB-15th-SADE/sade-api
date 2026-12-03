import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { ArrowLeft, ArrowRight } from 'lucide-react';
import { Button } from '../components/ui/button';
import { useT } from '../i18n/i18n';
import './demo-tour.css';

const seenKey = 'sade.public-demo.tour-seen';
export function isFirstTourVisit() {
  try { return localStorage.getItem(seenKey) !== '1'; } catch { return true; }
}

type Stop = { anchor: string; route?: string; interactive?: boolean; title: string; copy: string };
const stops: Stop[] = [
  { anchor: 'language', interactive: true, title: 'Choose your language', copy: 'Welcome to SADE. Pick English or 한국어 in the sidebar, and I’ll show you around.' },
  { anchor: 'theme', interactive: true, title: 'Choose your theme', copy: 'Use the sun or moon to switch between dark and light. Continue when the dashboard feels comfortable.' },
  { anchor: 'assets', route: '/overview', title: 'Start with the big picture', copy: 'These are the APIs found in the latest analysis. The trend shows how your inventory has changed.' },
  { anchor: 'search', route: '/inventory', interactive: true, title: 'Find an API', copy: 'Search by path or filter by priority. Open an API to see its fields, owner and the evidence behind its grade.' },
  { anchor: 'flow-views', route: '/flows', interactive: true, title: 'Follow a request', copy: 'Switch between service and API views to see which systems connect. Select a connection to inspect its evidence.' },
  { anchor: 'Connect', route: '/code', title: 'See where the evidence comes from', copy: 'Connect brings together source code, API specifications and request logs. Here you can inspect a code scan and its deployment evidence.' },
  { anchor: 'Rules', route: '/scoperules', title: 'Understand the rules', copy: 'Access Scope defines partner and internal networks. Data Types identifies the sensitive fields used in analysis.' },
  { anchor: 'chat', route: '/assessments', title: 'Review a finding together', copy: 'Open an assessment to see its evidence and suggested action. Use the chat button to ask SADE AI about this analysis.' },
];

export function DemoTour({ onClose }: { onClose: () => void }) {
  const t = useT(), navigate = useNavigate(), location = useLocation();
  const entry = useRef(location.pathname + location.search);
  const [index, setIndex] = useState(0);
  const stop = stops[index]!;
  const card = useRef<HTMLDivElement>(null), halo = useRef<HTMLDivElement>(null);
  const mascot = useRef<HTMLImageElement>(null), title = useRef<HTMLHeadingElement>(null);
  const traveler = useRef<HTMLImageElement>(null);
  const playedArrival = useRef(false);
  const selector = '[data-tour-anchor="' + stop.anchor + '"]';

  useEffect(() => {
    try { localStorage.setItem(seenKey, '1'); } catch { /* The tour still works for this visit. */ }
  }, []);

  function go(next: number) {
    const route = stops[next]?.route;
    if (route) {
      navigate(route, { replace: true });
    } else if (stop.route) {
      navigate(entry.current, { replace: true });
    }
    setIndex(next);
  }

  useLayoutEffect(() => {
    const panel = card.current!, ring = halo.current!;
    let target: HTMLElement | null = null;
    let frame = 0;
    function layout() {
      const found = document.querySelector<HTMLElement>(selector);
      if (found !== target) {
        if (target) observer.unobserve(target);
        target = found;
        if (target) {
          observer.observe(target);
          target.scrollIntoView?.({ block: 'nearest', inline: 'nearest', behavior: 'instant' });
        }
      }
      const rect = target?.getBoundingClientRect();
      const w = window.innerWidth, h = window.innerHeight;
      const margin = 12, gap = 18;
      const cw = panel.offsetWidth, ch = panel.offsetHeight;
      let x = (w - cw) / 2, y = (h - ch) / 2;
      if (rect && rect.width && rect.height) {
        // Some product tables have a minimum width on mobile. Highlight only their visible portion.
        const left = Math.max(2, rect.left - 5), top = Math.max(2, rect.top - 5);
        const right = Math.min(w - 2, rect.right + 5), bottom = Math.min(h - 2, rect.bottom + 5);
        Object.assign(ring.style, { left: left + 'px', top: top + 'px', width: Math.max(0, right - left) + 'px', height: Math.max(0, bottom - top) + 'px' });
        if (right + gap + cw <= w - margin) {
          x = right + gap;
          y = (top + bottom - ch) / 2;
        } else {
          x = (left + right - cw) / 2;
          y = bottom + gap + ch <= h - margin || top < h - bottom ? bottom + gap : top - gap - ch;
        }
      } else {
        Object.assign(ring.style, { width: '0px', height: '0px' });
      }
      panel.style.left = Math.max(margin, Math.min(x, w - margin - cw)) + 'px';
      panel.style.top = Math.max(margin, Math.min(y, h - margin - ch)) + 'px';
      if (!playedArrival.current && rect && mascot.current) {
        const start = document.querySelector('[data-tour-logo]')?.getBoundingClientRect();
        const end = mascot.current.getBoundingClientRect();
        if (start && traveler.current?.animate && !window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
          const timing = { duration: 580, easing: 'cubic-bezier(.22,1,.36,1)' };
          traveler.current.animate([
            { transform: 'translate(' + start.left + 'px,' + start.top + 'px) rotate(-12deg)', opacity: 1 },
            { transform: 'translate(' + end.left + 'px,' + end.top + 'px)', opacity: 1 },
          ], timing);
          mascot.current.animate([{ opacity: 0 }, { opacity: 0 }], timing);
        }
        playedArrival.current = true;
      }
    }
    const schedule = () => { cancelAnimationFrame(frame); frame = requestAnimationFrame(layout); };
    const observer = new ResizeObserver(schedule);
    observer.observe(panel);
    const mutations = new MutationObserver(schedule);
    mutations.observe(document.getElementById('root') ?? document.body, { subtree: true, childList: true });
    window.addEventListener('scroll', schedule, true);
    window.addEventListener('resize', schedule);
    layout();
    title.current?.focus({ preventScroll: true });
    return () => {
      observer.disconnect();
      mutations.disconnect();
      window.removeEventListener('scroll', schedule, true);
      window.removeEventListener('resize', schedule);
      cancelAnimationFrame(frame);
    };
  }, [selector]);

  useEffect(() => {
    const closeWithFocus = () => {
      onClose();
      document.getElementById('demo-tour-replay')?.focus({ preventScroll: true });
    };
    function keydown(event: KeyboardEvent) {
      if (event.key === 'Escape') { event.preventDefault(); closeWithFocus(); return; }
      if (event.key !== 'Tab' || !card.current) return;
      const anchor = document.querySelector<HTMLElement>(selector);
      const choices = stop.interactive && anchor
        ? (anchor.matches('button,input') ? [anchor] : Array.from(anchor.querySelectorAll<HTMLElement>('button,input'))) : [];
      const buttons: HTMLElement[] = [...choices, ...card.current.querySelectorAll<HTMLButtonElement>('button')];
      const current = buttons.indexOf(document.activeElement as HTMLElement);
      event.preventDefault();
      const next = current < 0 ? (event.shiftKey ? buttons.length - 1 : 0) : (current + (event.shiftKey ? -1 : 1) + buttons.length) % buttons.length;
      buttons[next]?.focus();
    }
    function pointerdown(event: PointerEvent) {
      if (!(event.target instanceof Element) || card.current?.contains(event.target)) return;
      if (stop.interactive && event.target.closest(selector)) return;
      // Choosing another product action hands control back to the visitor.
      onClose();
    }
    document.addEventListener('keydown', keydown);
    document.addEventListener('pointerdown', pointerdown, true);
    window.addEventListener('popstate', onClose);
    return () => {
      document.removeEventListener('keydown', keydown);
      document.removeEventListener('pointerdown', pointerdown, true);
      window.removeEventListener('popstate', onClose);
    };
  }, [onClose, selector, stop.interactive]);

  function finish() {
    onClose();
    document.getElementById('demo-tour-replay')?.focus({ preventScroll: true });
  }
  return <>
    <div aria-hidden="true" ref={halo} className="sade-tour-halo" />
    <img ref={traveler} alt="" src="/logo-white.svg" width="29" height="34" className="pointer-events-none fixed top-0 left-0 z-[102] opacity-0" />
    <div ref={card} role="dialog" aria-labelledby="demo-tour-heading" aria-describedby="demo-tour-copy"
      className="sade-tour-card rounded-xl border border-line bg-card p-4 text-foreground shadow-xl">
      <div className="flex items-center gap-3">
        <span className="sade-guide-mark grid size-11 shrink-0 place-items-center rounded-xl">
          <img ref={mascot} src="/logo-white.svg" alt="" width="29" height="34" />
        </span>
        <div className="min-w-0">
          <p className="mb-0.5 text-xs font-medium text-primary-text">{t('SADE guide')} <span className="ml-1 tabular-nums text-muted-foreground">{index + 1} / {stops.length}</span></p>
          <h2 ref={title} id="demo-tour-heading" tabIndex={-1} className="text-base font-semibold leading-tight outline-none">{t(stop.title)}</h2>
        </div>
      </div>
      <p key={index} id="demo-tour-copy" className="mt-3 text-sm leading-relaxed text-muted-foreground">{t(stop.copy)}</p>
      <div className="mt-4 flex items-center gap-2">
        <Button type="button" variant="ghost" size="sm" onClick={finish}>{t('Skip tour')}</Button>
        <div className="ml-auto flex gap-1">
          {index > 0 && <Button type="button" variant="ghost" size="icon" aria-label={t('Previous step')} onClick={() => go(index - 1)}><ArrowLeft /></Button>}
          <Button type="button" size="sm" onClick={() => index === stops.length - 1 ? finish() : go(index + 1)}>
            {index === stops.length - 1 ? t('Finish tour') : t('Next step')}<ArrowRight />
          </Button>
        </div>
      </div>
    </div>
  </>;
}
