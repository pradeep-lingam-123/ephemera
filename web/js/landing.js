// Motion for the landing page and the static pages: the menu, scroll
// reveals, the tagline and the how-it-works stage. Plain DOM, no library:
// this origin holds the key store, so it loads no code but its own (T-26).
//
// Everything degrades: without IntersectionObserver content is simply
// shown, and with reduced motion nothing moves (style.css turns movement
// into opacity changes, and the tagline and the stage do not animate).

const root = document.documentElement;
const reduce = matchMedia('(prefers-reduced-motion: reduce)');
root.classList.add('motion');

/** The floating bar's menu on narrow screens. */
function menu() {
  const toggle = document.querySelector('.nav-toggle');
  const panel = document.getElementById('nav-panel');
  if (!toggle || !panel) return;
  const links = [...panel.querySelectorAll('a')];
  // 60 ms apart, the whole sequence within 400 ms however long the menu.
  const gap = links.length > 1 ? Math.min(60, 400 / (links.length - 1)) : 0;

  const setOpen = (open) => {
    root.classList.toggle('nav-open', open);
    toggle.setAttribute('aria-expanded', String(open));
    toggle.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
    links.forEach((a, i) => { a.style.transitionDelay = open ? `${Math.round(i * gap)}ms` : '0ms'; });
    if (open) links[0]?.focus({ preventScroll: true });
  };
  toggle.addEventListener('click', () => setOpen(!root.classList.contains('nav-open')));
  links.forEach((a) => a.addEventListener('click', () => setOpen(false)));
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && root.classList.contains('nav-open')) {
      setOpen(false);
      toggle.focus();
    }
  });
  matchMedia('(min-width: 721px)').addEventListener('change', (m) => { if (m.matches) setOpen(false); });
}

/** Sections rise into place once, as they enter the viewport. */
function reveals() {
  const items = document.querySelectorAll('.reveal');
  if (!('IntersectionObserver' in window)) {
    items.forEach((el) => el.classList.add('in'));
    return;
  }
  const io = new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (e.isIntersecting) {
        e.target.classList.add('in');
        io.unobserve(e.target);
      }
    }
  }, { rootMargin: '0px 0px -8% 0px', threshold: 0.08 });
  items.forEach((el) => io.observe(el));
}

/**
 * The tagline: each word lights up in reading order as the paragraph
 * scrolls through the viewport, one at a time. The scroll listener only
 * exists while the paragraph is on screen, and does its work at most once
 * a frame.
 */
function tagline() {
  const p = document.getElementById('tagline');
  if (!p || reduce.matches || !('IntersectionObserver' in window)) return;
  const words = [];
  for (const node of [...p.childNodes]) {
    if (node.nodeType !== Node.TEXT_NODE) continue;
    const frag = document.createDocumentFragment();
    for (const part of node.textContent.split(/(\s+)/)) {
      if (!part) continue;
      if (/^\s+$/.test(part)) {
        frag.append(part);
        continue;
      }
      const span = document.createElement('span');
      span.className = 'word';
      span.textContent = part;
      words.push(span);
      frag.append(span);
    }
    node.replaceWith(frag);
  }

  let queued = false;
  const update = () => {
    queued = false;
    const r = p.getBoundingClientRect();
    // From the top of the paragraph at 85% of the viewport to its bottom
    // at 45%: the stretch over which every word lights up.
    const start = innerHeight * 0.85;
    const end = innerHeight * 0.45;
    const progress = (start - r.top) / (start - end + r.height);
    const lit = Math.max(0, Math.min(words.length, Math.floor(progress * (words.length + 1))));
    words.forEach((w, i) => w.classList.toggle('on', i < lit));
  };
  const onScroll = () => {
    if (!queued) {
      queued = true;
      requestAnimationFrame(update);
    }
  };
  new IntersectionObserver(([e]) => {
    if (e.isIntersecting) {
      addEventListener('scroll', onScroll, { passive: true });
      update();
    } else {
      removeEventListener('scroll', onScroll);
    }
  }).observe(p);
}

/**
 * How it works: three tabs drive a small stage where an envelope travels
 * from your device to the server to theirs. It steps by itself while in
 * view, stops for good once someone picks a step, and pauses under the
 * pointer or keyboard focus.
 */
function howItWorks() {
  const stage = document.getElementById('how-stage');
  if (!stage) return;
  const track = stage.querySelector('.stage-track');
  const envelope = stage.querySelector('.envelope');
  const tabs = [...document.querySelectorAll('.how-steps [role=tab]')];
  const tiles = {
    you: stage.querySelector('.node.you .tile'),
    relay: stage.querySelector('.node.relay .tile'),
    them: stage.querySelector('.node.them .tile'),
  };

  // Envelope positions, measured from the real layout.
  const place = () => {
    const base = track.getBoundingClientRect();
    for (const [name, tile] of Object.entries(tiles)) {
      const r = tile.getBoundingClientRect();
      const x = Math.round(r.left - base.left + (r.width - envelope.offsetWidth) / 2);
      stage.style.setProperty(`--x-${name}`, `${x}px`);
    }
  };

  let step = 1;
  let timer = null;
  let chosen = false;
  let visible = false;
  let paused = false;

  const show = (n, focus = false) => {
    step = n;
    stage.dataset.step = String(n);
    stage.setAttribute('aria-labelledby', tabs[n - 1].id);
    tabs.forEach((t, i) => {
      const on = i === n - 1;
      t.setAttribute('aria-selected', String(on));
      t.tabIndex = on ? 0 : -1;
    });
    if (focus) tabs[n - 1].focus();
  };
  const stop = () => {
    clearInterval(timer);
    timer = null;
  };
  const play = () => {
    if (timer || chosen || paused || !visible || reduce.matches) return;
    timer = setInterval(() => show((step % tabs.length) + 1), 3800);
  };
  const choose = (n, focus) => {
    chosen = true;
    stop();
    show(n, focus);
  };

  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => choose(i + 1));
    tab.addEventListener('keydown', (e) => {
      const n = tabs.length;
      const next = {
        ArrowDown: i + 1, ArrowRight: i + 1, ArrowUp: i - 1, ArrowLeft: i - 1, Home: 0, End: n - 1,
      }[e.key];
      if (next === undefined) return;
      e.preventDefault();
      choose(((next % n) + n) % n + 1, true);
    });
  });

  const area = stage.closest('.how');
  area.addEventListener('pointerenter', () => { paused = true; stop(); });
  area.addEventListener('pointerleave', () => { paused = false; play(); });
  area.addEventListener('focusin', () => { paused = true; stop(); });
  area.addEventListener('focusout', () => { paused = false; play(); });

  new IntersectionObserver(([e]) => {
    visible = e.isIntersecting;
    if (visible) play();
    else stop();
  }, { threshold: 0.4 }).observe(stage);
  new ResizeObserver(place).observe(track);
  place();
}

/** The closing call to action goes back to the one sign-up form. */
function start() {
  const button = document.getElementById('btn-start');
  const input = document.getElementById('username');
  if (!button || !input) return;
  button.addEventListener('click', () => {
    input.scrollIntoView({ behavior: reduce.matches ? 'auto' : 'smooth', block: 'center' });
    input.focus({ preventScroll: true });
  });
}

menu();
reveals();
tagline();
howItWorks();
start();
