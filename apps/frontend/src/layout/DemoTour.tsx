import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { ArrowLeft, ArrowRight } from 'lucide-react';
import { Button } from '../components/ui/button';
import { LangScope, useT } from '../i18n/i18n';
import { useTourReady } from './useTourReady';
import { FarewellSnake, flySnake, snakeImage } from './TourSnake';
import './demo-tour.css';

const seenKey = 'sade.public-demo.tour-seen';
export function isFirstTourVisit() {
  try { return localStorage.getItem(seenKey) !== '1'; } catch { return true; }
}

function rememberVisibleGuide() {
  if (document.visibilityState === 'hidden') return;
  try { localStorage.setItem(seenKey, '1'); } catch { /* Storage may be disabled. */ }
}

type Stop = { anchor?: string; route?: string; interactive?: boolean; action?: string; title: string; copy: string };
const stops: Stop[] = [
  { anchor: 'language', interactive: true, title: 'Choose your language', copy: 'Pick a language here. I’ll show you around.' },
  { anchor: 'theme', interactive: true, title: 'Choose your theme', copy: 'Use the sun or moon to switch the theme.' },
  { anchor: 'assets', route: '/overview', title: 'Overview', copy: 'Start here to see how many APIs you have and which need attention.' },
  { route: '/specs', title: 'API specifications', copy: 'A specification tells us which paths, methods and fields a service declares.' },
  { route: '/code', title: 'Source code', copy: 'A code scan finds implemented APIs and the services they call.' },
  { route: '/logs', title: 'Request logs', copy: 'Logs tell us which APIs received requests and when.' },
  { anchor: 'inventory-api', route: '/inventory', action: 'Open an API', title: 'API inventory', copy: 'Code, specifications and logs meet here. Pick an API path to open its details.' },
  { anchor: 'detail-tabs', interactive: true, title: 'Inside an API', copy: 'Try Summary, Fields and Priority Evidence to see what shaped this API’s grade.' },
  { anchor: 'sensitive', route: '/flows', action: 'Show sensitive data', title: 'Service flows', copy: 'The map connects services and databases. Choose Sensitive data to follow a field.' },
  { anchor: 'data-type', action: 'Trace a type', title: 'Choose a data type', copy: 'Pick a sensitive data type from the list to trace it.' },
  { anchor: 'data-views', interactive: true, title: 'Trace this data type', copy: 'Switch views to see the related APIs, services and table entries.' },
  { route: '/datatypes', title: 'Data type rules', copy: 'These rules identify fields such as contact details and credentials.' },
  { route: '/scoperules', title: 'Access scope rules', copy: 'These network ranges help distinguish partner and internal traffic.' },
  { route: '/assessments', title: 'Assessments', copy: 'Open a check to see its result, supporting evidence and suggested action.' },
  { anchor: 'chat', route: '/assessments', title: 'SADE AI', copy: 'Ask me about an API or a finding using this chat button.' },
];

const tourTitles = {
  'Overview': '개요',
  'API inventory': 'API 인벤토리',
  'Access scope rules': '접근 범위 규칙',
  'Assessments': '보안 점검',
  'SADE AI': 'SADE AI',
};

export function DemoTour({ onClose }: { onClose: () => void }) {
  return <LangScope words={tourTitles}><Guide onClose={onClose} /></LangScope>;
}

function Guide({ onClose }: { onClose: () => void }) {
  const t = useT(), navigate = useNavigate(), location = useLocation();
  const visited = useRef<string[]>([]);
  const [index, setIndex] = useState(0);
  const stop = stops[index]!;
  const card = useRef<HTMLDivElement>(null), halo = useRef<HTMLDivElement>(null);
  const mascot = useRef<HTMLImageElement>(null), title = useRef<HTMLHeadingElement>(null);
  const traveler = useRef<HTMLImageElement>(null);
  const playedArrival = useRef(false);
  const arrival = useRef<Animation | null>(null);
  const lastPosition = useRef<DOMRect | null>(null);
  const [farewell, setFarewell] = useState<DOMRect | null>(null);
  const selector = stop.anchor ? '[data-tour-anchor="' + stop.anchor + '"]' : '#content h1';
  const params = new URLSearchParams(location.search);
  const pageMatches = (!stop.route || location.pathname === stop.route)
    && (stop.anchor !== 'detail-tabs' || params.has('api'))
    && (stop.anchor !== 'data-type' || params.get('sensitive') === '1')
    && (stop.anchor !== 'data-views' || params.has('data'));
  const ready = useTourReady(index, selector, pageMatches && !farewell);
  const [leaving, setLeaving] = useState<typeof ready>(null);
  const stepTimer = useRef<number | null>(null);
  const visible = ready ?? leaving;

  useLayoutEffect(() => {
    const logo = document.querySelector('[data-tour-logo]');
    return () => {
      if (stepTimer.current !== null) window.clearTimeout(stepTimer.current);
      logo?.removeAttribute('data-guide-away');
    };
  }, []);

  const finish = useCallback((returnFocus = true) => {
    if (stepTimer.current !== null) window.clearTimeout(stepTimer.current);
    stepTimer.current = null;
    const from = (arrival.current?.playState === 'running' ? traveler.current : mascot.current)?.getBoundingClientRect() ?? lastPosition.current;
    if (from && playedArrival.current) {
      rememberVisibleGuide();
      setFarewell(from);
    }
    else onClose();
    if (returnFocus) document.getElementById('demo-tour-replay')?.focus({ preventScroll: true });
  }, [onClose]);

  function go(next: number) {
    if (!ready || stepTimer.current !== null) return;
    const current = location.pathname + location.search;
    visited.current[index] = current;
    const route = next < index ? visited.current[next] : stops[next]?.route;
    function changeStep() {
      stepTimer.current = null;
      setLeaving(null);
      if (route && route !== current) navigate(route, { replace: true });
      setIndex(next);
    }
    if (window.matchMedia?.('(prefers-reduced-motion: no-preference)').matches) {
      setLeaving(ready);
      stepTimer.current = window.setTimeout(changeStep, 160);
    } else changeStep();
  }

  useLayoutEffect(() => {
    if (farewell) return;
    if (!ready) {
      if (!playedArrival.current) document.querySelector('[data-tour-logo]')?.removeAttribute('data-guide-away');
      return;
    }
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
      let x = w - cw - margin, y = h - ch - margin;
      ring.hidden = true;
      if (stop.anchor && rect && rect.width && rect.height) {
        // Some product tables have a minimum width on mobile. Highlight only their visible portion.
        const left = Math.max(2, rect.left - 5), top = Math.max(2, rect.top - 5);
        const right = Math.min(w - 2, rect.right + 5), bottom = Math.min(h - 2, rect.bottom + 5);
        ring.hidden = right <= left || bottom <= top;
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
      panel.toggleAttribute('data-highlighted', !ring.hidden);
      panel.style.left = Math.max(margin, Math.min(x, w - margin - cw)) + 'px';
      panel.style.top = Math.max(margin, Math.min(y, h - margin - ch)) + 'px';
      const end = mascot.current?.getBoundingClientRect();
      if (end) lastPosition.current = end;
      if (!playedArrival.current && end) {
        const logo = document.querySelector('[data-tour-logo]');
        const start = logo?.getBoundingClientRect();
        logo?.setAttribute('data-guide-away', '');
        if (start?.width && traveler.current?.animate && !window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
          panel.dataset.arriving = '';
          arrival.current = flySnake(traveler.current, start, end, false);
          arrival.current.onfinish = () => {
            delete panel.dataset.arriving;
            rememberVisibleGuide();
            if (document.activeElement === document.body || document.activeElement?.id === 'demo-tour-replay') {
              title.current?.focus({ preventScroll: true });
            }
          };
        } else rememberVisibleGuide();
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
      if (arrival.current && arrival.current.playState !== 'finished') {
        playedArrival.current = false;
      }
      arrival.current?.cancel();
      arrival.current = null;
      delete panel.dataset.arriving;
      observer.disconnect();
      mutations.disconnect();
      window.removeEventListener('scroll', schedule, true);
      window.removeEventListener('resize', schedule);
      cancelAnimationFrame(frame);
    };
  }, [selector, ready, stop.anchor, farewell]);

  useEffect(() => {
    // Loading screens and the initial router redirect can receive input before
    // a visitor has seen anything. Only an actual guide can be dismissed.
    if (!ready || farewell) return;
    const leavePage = () => finish(false);
    function keydown(event: KeyboardEvent) {
      if (event.target instanceof Element && event.target.closest('[role="dialog"]') && !card.current?.contains(event.target)) return;
      if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); finish(); return; }
      if (event.key !== 'Tab' || !card.current) return;
      const anchor = document.querySelector<HTMLElement>(selector);
      const choices = (stop.interactive || stop.action) && anchor
        ? (anchor.matches('button,input,a') ? [anchor] : Array.from(anchor.querySelectorAll<HTMLElement>('button,input,a'))) : [];
      const buttons: HTMLElement[] = [...choices, ...card.current.querySelectorAll<HTMLButtonElement>('button')];
      const current = buttons.indexOf(document.activeElement as HTMLElement);
      event.preventDefault();
      const next = current < 0 ? (event.shiftKey ? buttons.length - 1 : 0) : (current + (event.shiftKey ? -1 : 1) + buttons.length) % buttons.length;
      buttons[next]?.focus();
    }
    function pointerdown(event: PointerEvent) {
      if (stepTimer.current !== null) return;
      if (card.current?.hasAttribute('data-arriving')) return;
      if (!(event.target instanceof Element) || card.current?.contains(event.target)) return;
      if ((stop.interactive || stop.action) && event.target.closest(selector)) return;
      if (stop.anchor === 'inventory-api' && event.target.closest('tr')?.querySelector(selector)) return;
      // Choosing another product action hands control back to the visitor.
      leavePage();
    }
    function choose(event: MouseEvent) {
      if (!stop.action || !ready || !(event.target instanceof Element) || event.ctrlKey || event.shiftKey || event.metaKey || event.altKey) return;
      if (event.target.closest(selector) || (stop.anchor === 'inventory-api' && event.target.closest('tr')?.querySelector(selector))) go(index + 1);
    }
    document.addEventListener('click', choose, true);
    document.addEventListener('keydown', keydown, true);
    document.addEventListener('pointerdown', pointerdown, true);
    function onHistoryChange() {
      if (!card.current?.hasAttribute('data-arriving')) leavePage();
    }
    window.addEventListener('popstate', onHistoryChange);
    return () => {
      document.removeEventListener('click', choose, true);
      document.removeEventListener('keydown', keydown, true);
      document.removeEventListener('pointerdown', pointerdown, true);
      window.removeEventListener('popstate', onHistoryChange);
    };
  }, [finish, farewell, selector, stop, ready, index, location.pathname, location.search]);
  function advance() {
    if (stepTimer.current !== null) return;
    if (index === stops.length - 1) return finish();
    if (stop.action) {
      const target = document.querySelector<HTMLElement>(selector);
      if (target) { target.click(); return; }
      const next = stops.findIndex((step, i) => i > index && step.route);
      if (next >= 0) go(next);
      else finish();
      return;
    }
    go(index + 1);
  }
  if (farewell) return <FarewellSnake from={farewell} onDock={onClose} />;
  if (!visible) return null;
  const phase = leaving ? 'leaving' : index > 0 || visited.current.length > 0 ? 'entering' : undefined;
  return <>
    <div key={'halo-' + index} hidden={!stop.anchor || !visible.found} data-phase={phase} aria-hidden="true" ref={halo} className="sade-tour-halo" />
    <img ref={traveler} alt="" src={snakeImage} className="sade-snake-traveler opacity-0" />
    <div key={index} data-phase={phase} ref={card} role="dialog" aria-labelledby="demo-tour-heading" aria-describedby="demo-tour-copy"
      className="sade-tour-card flex items-end gap-3 text-foreground">
      <span className="sade-guide-mark mb-3 grid shrink-0 place-items-center">
        <img key={index} ref={mascot} src={snakeImage} alt="" width="38" height="45" />
      </span>
      <div className="sade-guide-bubble min-w-0 flex-1 rounded-2xl border border-line bg-card p-4 shadow-xl">
          <p className="mb-0.5 text-xs font-medium text-primary-text">{t('SADE guide')} <span className="ml-1 tabular-nums text-muted-foreground">{index + 1} / {stops.length}</span></p>
          <h2 ref={title} id="demo-tour-heading" tabIndex={-1} className="text-base font-semibold leading-tight outline-none">{t(stop.title)}</h2>
      <p id="demo-tour-copy" className="mt-2 text-sm leading-relaxed">{t(visible.found ? stop.copy : 'This view has no example to show. We can move on.')}</p>
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Button type="button" variant="ghost" size="sm" className="pointer-coarse:min-h-11" onClick={() => finish()}>{t('Skip tour')}</Button>
        <div className="ml-auto flex min-w-0 max-w-full items-center gap-1">
          {index > 0 && <Button type="button" variant="ghost" size="icon" className="pointer-coarse:size-11" aria-label={t('Previous step')} onClick={() => go(index - 1)}><ArrowLeft /></Button>}
          <Button type="button" size="sm" className="h-auto min-h-8 min-w-0 shrink whitespace-normal py-1 pointer-coarse:min-h-11" onClick={advance}>
            <span>{index === stops.length - 1 ? t('Finish tour') : t((visible.found && stop.action) || 'Next step')}</span><ArrowRight />
          </Button>
        </div>
      </div>
      </div>
    </div>
  </>;
}
