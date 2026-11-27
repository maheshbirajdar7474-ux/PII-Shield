import { useEffect, useRef } from 'react';

const HERO_TEXT = 'Your data never leaves this tab.';

interface ShieldHeroProps {
  backendConnected: boolean;
}

export function ShieldHero({ backendConnected }: ShieldHeroProps) {
  const heroRef = useRef<HTMLElement | null>(null);
  const tiltRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const calm =
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion:reduce)').matches;
    if (calm) return;

    const rootEl = heroRef.current;
    const tiltEl = tiltRef.current;
    if (!rootEl || !tiltEl) return;

    const chs = Array.from(rootEl.querySelectorAll<HTMLElement>('.ch'));
    let mx = window.innerWidth / 2;
    let my = window.innerHeight / 2;
    let rx = 0;
    let ry = 0;
    let rafId = 0;

    const onMove = (e: PointerEvent) => {
      mx = e.clientX;
      my = e.clientY;
    };

    window.addEventListener('pointermove', onMove, { passive: true });

    const loop = () => {
      if (window.scrollY < window.innerHeight) {
        rx += (-(my / window.innerHeight - 0.5) * 36 - rx) * 0.06;
        ry += ((mx / window.innerWidth - 0.5) * 56 - ry) * 0.06;
        tiltEl.style.setProperty('--rx', `${rx}deg`);
        tiltEl.style.setProperty('--ry', `${ry}deg`);

        for (const c of chs) {
          const r = c.getBoundingClientRect();
          const t = Math.max(
            0,
            1 - Math.hypot(mx - r.left - r.width / 2, my - r.top - r.height / 2) / 230
          );
          c.style.fontVariationSettings = `'wght' ${Math.round(300 + t * 500)}`;
          c.style.transform = `translateY(${-t * 14}px) scale(${1 + t * 0.2})`;
          c.style.color = t > 0.04 ? `hsl(${170 + t * 170} 100% 68%)` : '';
        }
      }
      rafId = window.requestAnimationFrame(loop);
    };

    rafId = window.requestAnimationFrame(loop);

    return () => {
      window.removeEventListener('pointermove', onMove);
      window.cancelAnimationFrame(rafId);
    };
  }, []);

  let charIndex = 0;

  return (
    <header className="hero" ref={heroRef}>
      <div>
        <div className="brand-mark">
          <span className="brand-dot" aria-hidden="true" />
          <span>CipherVeil</span>
          <span className="brand-sub">· Zero-Egress Privacy Studio</span>
        </div>
        <p className="badge">
          🔒 100% on-device · zero raw PII egress
          {backendConnected ? ' · metadata API ready' : ''}
        </p>
        <h1 id="title" aria-label={HERO_TEXT}>
          {HERO_TEXT.split(' ').map((word, wIdx) => (
            <span key={`${word}-${wIdx}`} className="w" aria-hidden="true">
              {Array.from(word).map((ch, cIdx) => {
                const delay = charIndex * 35;
                charIndex += 1;
                return (
                  <span
                    key={`${ch}-${cIdx}`}
                    className="ch"
                    style={{ animationDelay: `${delay}ms` }}
                  >
                    {ch}
                  </span>
                );
              })}
            </span>
          ))}
        </h1>
        <p className="lead">
          Paste text or drop a .txt/.csv. CipherVeil finds emails, phones, IPs, PAN, Aadhaar and
          cards, then masks them instantly.
        </p>
        <a className="btn" href="#tool">
          <span>Start redacting</span>
        </a>
      </div>

      <div className="scene" aria-hidden="true">
        <div className="tilt" ref={tiltRef}>
          <div className="ring3d" />
          <div className="core" />
          <div className="cube">
            <b className="face f1">PAN</b>
            <b className="face f2">Email</b>
            <b className="face f3">Card</b>
            <b className="face f4">Aadhaar</b>
            <b className="face f5">IP</b>
            <b className="face f6">Phone</b>
          </div>
        </div>
      </div>
    </header>
  );
}
