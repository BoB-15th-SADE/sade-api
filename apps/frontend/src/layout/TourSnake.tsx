import { useLayoutEffect, useRef } from 'react';
import { useT } from '../i18n/i18n';

export const snakeImage = '/logo-white.svg#guide';

function pose(x: number, y: number, scale: number, angle = 0, stretch = 1) {
  return `translate(${x}px, ${y}px) rotate(${angle}deg) scale(${scale / stretch}, ${scale * stretch}) translate(-50%, -50%)`;
}

// Keep both endpoints in viewport coordinates, even when a panel has scrolled.
export function flySnake(actor: HTMLImageElement, from: DOMRect, to: DOMRect, returning: boolean) {
  const x = from.left + from.width / 2, y = from.top + from.height / 2;
  const dx = to.left + to.width / 2 - x, dy = to.top + to.height / 2 - y;
  const direction = dx >= 0 ? 1 : -1;
  const start = from.width / 38, end = to.width / 38;
  if (!returning) {
    const launch = 1300, contact = 2060, duration = 2240;
    const frame = (ms: number, transform: string, easing = 'linear'): Keyframe =>
      ({ offset: ms / duration, transform, opacity: 1, easing });
    const launchX = x - 3 * direction, launchY = y + 5;
    const targetX = x + dx, targetY = y + dy;
    const frames = [
      frame(0, pose(x, y, start), 'ease-in-out'),
      frame(260, pose(x - 2 * direction, y + 2, start, -9 * direction, .88), 'ease-in-out'),
      frame(520, pose(x + 2 * direction, y - 1, start, 7 * direction, 1.04), 'ease-in-out'),
      frame(780, pose(x - 3 * direction, y + 3, start, -13 * direction, .80), 'ease-in-out'),
      frame(1040, pose(x + 3 * direction, y - 1, start, 10 * direction, 1.08), 'ease-in-out'),
      frame(launch, pose(launchX, launchY, start, -17 * direction, .69)),
    ];
    // Sample one arc for the compositor. Horizontal travel continues through its apex.
    const peakTime = .25;
    const peakTravel = peakTime * peakTime * (3 - 2 * peakTime);
    const peakHeight = from.height + (to.height - from.height) * peakTravel;
    const apex = Math.max(peakHeight * .62, Math.min(y, targetY) - 50);
    const contactStretch = 1.04;
    const contactY = targetY - to.height * (contactStretch - 1) / 2;
    for (let i = 1; i <= 32; i++) {
      const t = i / 32;
      const travel = t * t * (3 - 2 * t);
      const fall = Math.max(0, (t - peakTime) / (1 - peakTime));
      const height = t < peakTime
        ? apex + (launchY - apex) * (1 - t / peakTime) ** 2
        : apex + (contactY - apex) * fall * fall * (2 - fall);
      const uncoil = 1 - (1 - Math.min(t / peakTime, 1)) ** 2;
      const stretch = .69 + .45 * uncoil - (1.14 - contactStretch) * fall;
      const tilt = (-17 * (1 - uncoil) + 7 * Math.sin(Math.PI * t)) * direction;
      frames.push(frame(launch + (contact - launch) * t,
        pose(launchX + (targetX - launchX) * travel, height, start + (end - start) * travel, tilt, stretch)));
    }
    // Keep the lower edge planted while the body absorbs the landing and straightens.
    frames.push(frame(contact + 65, pose(targetX, targetY + to.height * .05, end, 0, .9), 'ease-out'),
      frame(duration, pose(targetX, targetY, end)));
    return actor.animate(frames, { duration });
  }
  const arc = Math.min(75, Math.hypot(dx, dy) * .16);
  function point(t: number, tilt: number, stretch: number) {
    return pose(x + dx * t, Math.max(24, y + dy * t - arc * Math.sin(Math.PI * t)),
      start + (end - start) * t, direction * tilt, stretch);
  }
  return actor.animate([
    { offset: 0, transform: pose(x, y, start), opacity: 1 },
    { offset: .13, transform: pose(x, y + 2, start, -6 * direction, .88), opacity: 1 },
    { offset: .36, transform: point(.28, 12, 1.08), opacity: 1 },
    { offset: .63, transform: point(.73, -6, 1.02), opacity: 1 },
    { offset: .88, transform: point(1, 3, .94), opacity: 1 },
    { offset: 1, transform: pose(x + dx, y + dy, end), opacity: 1 },
  ], { duration: 730, easing: 'cubic-bezier(.35,0,.26,1)', fill: 'forwards' });
}

export function FarewellSnake({ from, onDock }: { from: DOMRect; onDock: () => void }) {
  const t = useT(), actor = useRef<HTMLImageElement>(null), note = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const image = actor.current!, bubble = note.current!;
    const x = from.left + from.width / 2, y = from.top + from.height / 2;
    const resting = pose(x, y, from.width / 38);
    image.style.transform = resting;
    bubble.style.left = Math.max(8, Math.min(from.right + 10, window.innerWidth - bubble.offsetWidth - 8)) + 'px';
    bubble.style.top = Math.max(8, Math.min(from.top - bubble.offsetHeight, window.innerHeight - bubble.offsetHeight - 8)) + 'px';
    const motion = typeof image.animate === 'function' && !window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    const wave = motion ? image.animate([0, -15, 12, -9, 0].map(angle => ({
      transform: pose(x, y, from.width / 38, angle),
    })), { duration: 570, easing: 'ease-in-out' }) : null;
    let flight: Animation | undefined;
    const timer = window.setTimeout(() => {
      const home = document.querySelector('[data-tour-logo]')?.getBoundingClientRect();
      if (!motion || !home?.width) { onDock(); return; }
      bubble.hidden = true;
      flight = flySnake(image, from, home, true);
      flight.onfinish = onDock;
    }, 720);
    return () => {
      clearTimeout(timer);
      wave?.cancel();
      if (flight) { flight.onfinish = null; flight.cancel(); }
    };
  }, [from, onDock]);
  return <>
    <img ref={actor} alt="" src={snakeImage} className="sade-snake-traveler" />
    <div ref={note} role="status" className="sade-guide-bye pointer-events-none fixed z-[103] rounded-2xl border border-line bg-card px-4 py-2 text-sm font-semibold text-foreground shadow-lg">{t('Bye, bye!')}</div>
  </>;
}
