'use strict';

// The invitation: decrypts this guest's file, then shows an envelope that opens onto a set of story cards.
//
// Privacy: the key is the part of the link after '#', which browsers never send to the server.
// All wedding content lives in the encrypted file; this script only knows generic card types.
// Scheme (same as tools/lib.mjs): file id = first 16 hex of SHA-256(key), file = i/<id>.enc, AES-128-GCM.
// Videos are encrypted separately (m/<id>.enc: 12-byte IV, then ciphertext); their keys are in the guest's file.

const KEY_PATTERN = /^[A-Za-z0-9_-]{22}$/;
const STORE_KEY = 'invite-slide';
const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
const reducedMotion = () => motionQuery.matches;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));

/* ---------- Decryption ---------- */

function b64urlToBytes(s) {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function loadInvite() {
  const raw = location.hash.slice(1);
  if (!KEY_PATTERN.test(raw)) return { state: 'locked' };
  if (!window.isSecureContext || !window.crypto?.subtle) return { state: 'insecure' };

  const keyBytes = b64urlToBytes(raw);
  const id = toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', keyBytes))).slice(0, 16);

  let file;
  try {
    const res = await fetch(`i/${id}.enc`, { cache: 'no-store' });
    if (!res.ok) return { state: 'locked' };
    file = await res.json();
  } catch {
    return { state: 'offline' };
  }

  try {
    const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64urlToBytes(file.iv) }, key, b64urlToBytes(file.ct));
    return { state: 'open', data: JSON.parse(new TextDecoder().decode(pt)) };
  } catch {
    return { state: 'locked' };
  }
}

// A video file: fetched, decrypted with its key (from the guest's file) and handed to the player as a blob.
async function loadVideo({ src, key, type }) {
  const res = await fetch(src);
  if (!res.ok) throw new Error(`video ${res.status}`);
  const bytes = new Uint8Array(await res.arrayBuffer());
  const k = await crypto.subtle.importKey('raw', b64urlToBytes(key), { name: 'AES-GCM' }, false, ['decrypt']);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12) }, k, bytes.subarray(12));
  return URL.createObjectURL(new Blob([pt], { type: type || 'video/mp4' }));
}

/* ---------- DOM helpers ---------- */

// Text always goes in via text nodes, never as HTML.
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat(Infinity)) if (c != null && c !== false) node.append(c);
  return node;
}

// Static, hand-written icons (no user content goes in here).
const ICONS = {
  // The boat seen from above, bow pointing down the route.
  boat: '<svg viewBox="0 0 16 40" aria-hidden="true"><path class="hull" d="M8 39.5 C3 33 1.2 24 1.4 9 Q1.6 3 8 2.2 Q14.4 3 14.6 9 C14.8 24 13 33 8 39.5Z"/><path class="deck" d="M8 36.5 C4.5 31 3.4 25 3.4 20 L12.6 20 C12.6 25 11.5 31 8 36.5Z" opacity=".55"/><rect class="house" x="4.6" y="9" width="6.8" height="12" rx="1.6"/></svg>',
  prev: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 5l-7 7 7 7" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  next: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 5l7 7-7 7" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>',
};

function icon(name, cls) {
  const span = el('span', { class: cls });
  span.innerHTML = ICONS[name];
  return span;
}

const rule = () => el('span', { class: 'rule', 'aria-hidden': 'true' });

// "One & Two": the ampersand is set in italic (the only italic in the design).
function withAmp(text) {
  return String(text).split('&').flatMap((part, i) => (i ? [el('span', { class: 'amp' }, '&'), part] : [part]));
}

/* ---------- Photos ---------- */

// A photo that fills a box, scaled and shifted so that its subject (`focus`, as fractions of the
// photo, e.g. [0.5, 0.78]) lands at `target` (fractions of the box), or as close as it can get:
// it is zoomed in only a little beyond filling the box (MAX_ZOOM), so it stays sharp, and it never
// leaves a gap at the edges.
const MAX_ZOOM = 1.3;

function backdrop(cls, c, target) {
  if (!c.image) return null;
  const img = el('img', { src: c.image, alt: '', decoding: 'async' });
  const focus = Array.isArray(c.imageFocus) && c.imageFocus.length === 2 ? c.imageFocus.map(Number) : [0.5, 0.5];
  img.dataset.focus = JSON.stringify(focus);
  img.dataset.target = JSON.stringify(target);
  // A video (and its still, which must sit exactly where the video will) is never enlarged beyond
  // filling its box: the videos are only 720 px wide, so any zoom shows.
  if (c.video) img.dataset.maxZoom = '1';
  img.addEventListener('load', () => placePhoto(img));
  const clip = clipFor(c, img);
  const box = el('div', { class: `backdrop ${cls}`, 'aria-hidden': 'true' }, img, clip?.els);
  if (clip) box.clip = clip;
  return box;
}

// A looping video over the photo (`video` in the data; `videoSpeed` slows it down, e.g. 0.8).
// The photo is the video's first frame, so the video can fade in once it plays, without a jump.
// It loops through a second copy of itself: shortly before the end, the copy starts from the
// beginning and fades in on top, so the loop never cuts. The story loads and plays it (see
// buildStory); until then, or if it can't play (e.g. an iPhone in Low Power Mode, or "reduce
// motion" on), the photo stays.
const LOOP_FADE = 0.8; // seconds

function clipFor(c, img) {
  const file = c.video;
  if (!file?.src || !file.key || reducedMotion()) return null;
  const speed = Number(c.videoSpeed) > 0 ? Number(c.videoSpeed) : 1;
  const els = [0, 1].map(() => {
    const video = el('video', { class: 'clip', muted: true, playsinline: true, preload: 'auto' });
    video.muted = true; // the attribute alone doesn't count as muted for autoplay everywhere
    video.dataset.focus = img.dataset.focus;
    video.dataset.target = img.dataset.target;
    video.dataset.maxZoom = '1';
    video.addEventListener('loadedmetadata', () => { video.defaultPlaybackRate = speed; placePhoto(video); });
    return video;
  });
  const clip = { els, ready: false };
  let front = 0, playing = false, timer = null;
  const start = (video) => { video.playbackRate = speed; return video.play(); }; // some browsers reset the speed on load

  // Watches the playing copy; near its end, the other copy takes over with a fade.
  const tick = () => {
    clearTimeout(timer);
    if (!playing) return;
    const cur = els[front];
    const left = (cur.duration - cur.currentTime) / speed;
    if (!Number.isFinite(left)) { timer = setTimeout(tick, 100); return; }
    if (left > LOOP_FADE) { timer = setTimeout(tick, Math.min(250, (left - LOOP_FADE) * 1000)); return; }
    const next = els[1 - front];
    next.currentTime = 0;
    start(next).catch(() => { /* keeps showing the last frame */ });
    cur.classList.remove('top');
    next.classList.add('top', 'on');
    front = 1 - front;
    setTimeout(() => { if (els[front] !== cur) { cur.pause(); cur.classList.remove('on'); } }, LOOP_FADE * 1000 + 100);
    timer = setTimeout(tick, 250);
  };

  clip.load = async () => {
    const url = await loadVideo(file);
    els.forEach((v) => { v.src = url; });
    clip.ready = true;
  };
  clip.play = () => {
    if (playing || !clip.ready) return;
    playing = true;
    const cur = els[front];
    start(cur).then(() => { cur.classList.add('on'); tick(); })
      .catch(() => { playing = false; /* not allowed to play (e.g. Low Power Mode): the photo stays */ });
  };
  clip.pause = () => { playing = false; clearTimeout(timer); els.forEach((v) => v.pause()); };
  // Back to the first frame, which matches the photo (and the envelope's card, which copies it).
  clip.rewind = () => {
    clip.pause();
    front = 0;
    els.forEach((v) => { v.classList.remove('on', 'top'); try { v.currentTime = 0; } catch { /* not loaded yet */ } });
  };
  return clip;
}

// Works for photos and videos alike.
function placePhoto(img) {
  const box = img.parentElement;
  const w = box?.clientWidth, h = box?.clientHeight;
  const iw = img.naturalWidth || img.videoWidth, ih = img.naturalHeight || img.videoHeight;
  if (!w || !h || !iw || !ih) return;
  const [fx, fy] = JSON.parse(img.dataset.focus).map((v) => clamp(Number(v) || 0.5, 0.01, 0.99));
  let [tx, ty] = JSON.parse(img.dataset.target);
  // Cover: put the subject in the open space between the top line and the text block,
  // which is higher up on short screens. Measured from the layout (ignoring the text's
  // rise-in animation), so the photo lands in the same place whether or not the text is showing.
  const card = img.closest('.slide--cover');
  const above = card?.querySelector('.cover-top'), below = card?.querySelector('.eyebrow');
  if (above && below) {
    const yIn = (node) => { let y = 0; for (let n = node; n && n !== card; n = n.offsetParent) y += n.offsetTop; return y; };
    const textTop = yIn(below);
    ty = clamp((yIn(above) + above.offsetHeight + textTop) / 2 / h, 0.2, 0.5);
    box.style.setProperty('--eb', `${(textTop / h) * 100}%`); // where the shade behind the text starts
  }
  const fill = Math.max(w / iw, h / ih); // just covers the box
  const need = (t, f) => Math.max(t / f, (1 - t) / (1 - f)); // zoom at which the subject can reach the target
  const ideal = Math.max((w / iw) * need(tx, fx), (h / ih) * need(ty, fy));
  const scale = clamp(ideal, fill, fill * (Number(img.dataset.maxZoom) || MAX_ZOOM));
  const W = iw * scale, H = ih * scale;
  Object.assign(img.style, {
    width: `${W}px`, height: `${H}px`, objectFit: 'fill',
    left: `${clamp(tx * w - fx * W, w - W, 0)}px`,
    top: `${clamp(ty * h - fy * H, h - H, 0)}px`,
  });
}

const COVER_TARGET = [0.5, 0.36]; // the boat sits centred, in the open water above the names
const STRIP_TARGET = [0.5, 0.45]; // a little above the middle of a photo strip, before it fades
const FULL_TARGET = [0.5, 0.42];  // a full card's picture: the subject sits above the text

/* ---------- Cards ---------- */

function slide(kind, children, photo) {
  return el('section', { class: `slide slide--${kind}${photo ? ' has-photo' : ''}`, 'data-kind': kind },
    photo, el('div', { class: 'slide-inner' }, children));
}

function list(items) {
  return el('ul', { class: 'list' }, items.map((t) => el('li', {}, t)));
}

function coverCard(c) {
  const photo = backdrop('cover-photo', c, COVER_TARGET);
  // Names on two lines, the second starting with the "&": "One / & Two".
  const names = withAmp(c.title).flatMap((n) => (n.classList?.contains('amp') ? [el('br'), n] : [n]));
  const card = slide('cover', [
    Array.isArray(c.top) && el('p', { class: 'cover-top' }, c.top.map((t) => el('span', {}, t))),
    el('p', { class: 'eyebrow' }, c.eyebrow),
    el('h1', {}, names),
    c.lead && el('p', { class: 'lead' }, c.lead),
    c.text && el('p', { class: 'body' }, c.text),
    (c.date || c.place) && el('p', { class: 'cover-date' }, el('span', {}, c.date), c.place && el('span', {}, c.place)),
  ]);
  if (photo) card.prepend(photo); // full-screen, not a strip, so the card keeps its own padding
  return card;
}

const strip = (c) => backdrop('strip', c, STRIP_TARGET);

// The picture fills the top of the screen and the text sits below it in white, on a dark card.
function featureCard(c) {
  const picture = backdrop('full', c, FULL_TARGET);
  const node = slide('feature', [
    el('p', { class: 'eyebrow' }, c.eyebrow),
    el('h2', {}, c.title),
    c.text && el('p', { class: 'body' }, c.text),
    c.notes?.length > 0 && el('div', { class: 'notes' }, c.notes.map((n) => el('div', {},
      el('p', { class: 'eyebrow' }, n.label),
      el('p', { class: 'body' }, n.text)))),
  ], picture);
  node.classList.replace('has-photo', 'is-full');
  node.dataset.tone = 'dark';
  return node;
}

// The whole day on one card. The boat sails down the route one stop at a time
// (next/previous arrows, taps, swipes and arrow keys move it; see buildStory).
function dayCard(tl) {
  const stops = tl.stops;
  const n = stops.length;
  const pct = (i) => (n > 1 ? (i / (n - 1)) * 100 : 50);
  const dots = stops.map((_, i) => {
    const dot = el('span', { class: 'rail-dot' });
    dot.style.top = `${pct(i)}%`;
    return dot;
  });
  const fill = el('span', { class: 'rail-fill' });
  const boat = icon('boat', 'rail-boat');
  const time = el('p', { class: 'eyebrow' });
  const title = el('h2', {});
  const text = el('p', { class: 'body' });
  const note = tl.note ? el('p', { class: 'body aside' }, tl.note) : null;
  const stop = el('div', { class: 'day-stop', 'aria-live': 'polite' }, time, title, text, note);

  const node = slide('day', [
    tl.eyebrow && el('p', { class: 'eyebrow' }, tl.eyebrow),
    el('div', { class: 'day' },
      el('div', { class: 'rail', 'aria-hidden': 'true' }, el('span', { class: 'rail-line' }), fill, dots, boat),
      stop),
  ], strip(tl));

  const day = { node, count: n, index: 0 };
  let timer = null;
  const fillText = () => {
    const s = stops[day.index];
    time.textContent = s.time;
    title.textContent = s.title;
    text.textContent = s.text;
    if (note) note.hidden = day.index !== 0; // the note about times shows on the first stop only
  };
  day.set = (i, animate = true) => {
    day.index = clamp(i, 0, n - 1);
    dots.forEach((d, j) => { d.classList.toggle('passed', j < day.index); d.classList.toggle('current', j === day.index); });
    fill.style.height = `${pct(day.index)}%`;
    boat.style.top = `${pct(day.index)}%`;
    clearTimeout(timer);
    if (!animate || reducedMotion()) { stop.classList.remove('swap'); fillText(); return; }
    stop.classList.add('swap');
    timer = setTimeout(() => { fillText(); stop.classList.remove('swap'); }, 280);
  };
  day.set(0, false);
  return day;
}

function infoCard(c, d) {
  return slide('info', [
    el('p', { class: 'eyebrow' }, c.eyebrow),
    el('h2', {}, c.title),
    c.lead && el('p', { class: 'lead' }, c.lead),
    c.text && el('p', { class: 'body' }, c.text),
    (c.sections || []).map((s) => list(s.items)),
    c.includeStay && d.stay && el('div', { class: 'stay' },
      el('h3', { class: 'eyebrow' }, d.stay.title),
      el('p', {}, d.stay.text),
      // The button's label comes from the data too, so the public code says nothing about what it is.
      d.stay.link?.url && el('a', { class: 'btn btn-quiet', href: d.stay.link.url, target: '_blank', rel: 'noopener noreferrer' }, d.stay.link.label)),
    c.map && el('a', { class: 'btn', href: c.map, target: '_blank', rel: 'noopener noreferrer' }, 'Open in Maps'),
  ], c.image ? strip(c) : null);
}

function rsvpCard(c, d, story) {
  const many = /&| and /.test(d.guest.names);
  const number = String(d.whatsapp || '').replace(/[^0-9]/g, '');
  const text = many ? c.message?.many : c.message?.one;
  return slide('rsvp', [
    el('p', { class: 'eyebrow' }, c.eyebrow),
    el('h2', {}, c.title),
    el('p', { class: 'body' }, c.text),
    number && el('a', {
      class: 'btn',
      href: `https://wa.me/${number}${text ? `?text=${encodeURIComponent(text)}` : ''}`,
      target: '_blank', rel: 'noopener noreferrer',
    }, 'Reply on WhatsApp'),
    el('button', { class: 'btn btn-quiet', type: 'button', onclick: () => story.restart() }, 'Read again'),
    c.signoff && el('p', { class: 'signoff' }, c.signoff),
  ], strip(c));
}

/* ---------- Story viewer ---------- */

function buildStory(d) {
  const story = { goTo: () => {} };
  const slides = [];
  let day = null; // the day card, whose stops the arrows step through before moving on

  for (const c of d.cards || []) {
    if (c.type === 'cover') slides.push(coverCard(c));
    else if (c.type === 'feature') slides.push(featureCard(c));
    else if (c.type === 'info') slides.push(infoCard(c, d));
    else if (c.type === 'rsvp') slides.push(rsvpCard(c, d, story));
    else if (c.type === 'timeline' && c.stops?.length) {
      day = dayCard(c);
      day.slide = slides.length;
      slides.push(day.node);
    }
  }

  const track = el('div', { class: 'track' }, slides);
  const prev = el('button', { class: 'nav nav-prev', type: 'button', 'aria-label': 'Previous', disabled: true }); // the story starts on the first card
  const next = el('button', { class: 'nav nav-next', type: 'button', 'aria-label': 'Next' });
  prev.append(icon('prev'));
  next.append(icon('next'));
  const mark = d.monogram ? el('p', { class: 'mark', 'aria-hidden': 'true' }, d.monogram) : null;
  const hint = el('p', { class: 'swipe-hint' }, 'Tap or swipe');
  const root = el('div', { class: 'story' }, track, prev, next, mark, hint);
  // The cover's water, faded in at the bottom of the cards that have no photo of their own.
  if (d.opening?.image) root.style.setProperty('--water', `url("${d.opening.image}")`);

  let current = -1;
  let queued = false;
  let held = false; // while the envelope covers the story: no card is active, so the cover's text can rise in again

  // Videos: only the card on screen plays its video; the others wait, paused.
  const clips = slides.map((s) => s.querySelector('.backdrop')?.clip);
  const syncClips = () => clips.forEach((clip, i) => {
    if (!clip) return;
    if (i === current && !held && !document.hidden) clip.play();
    else clip.pause();
  });
  // Loads the videos one by one, in card order (the cover's first), while the envelope is still closed.
  story.loadClips = async () => {
    for (const clip of clips) {
      if (!clip) continue;
      try { await clip.load(); syncClips(); } catch { /* the photo stays */ }
    }
  };
  document.addEventListener('visibilitychange', syncClips);

  function update() {
    queued = false;
    if (held) return;
    const width = track.clientWidth || 1;
    const idx = clamp(Math.round(track.scrollLeft / width), 0, slides.length - 1);
    if (idx !== current) {
      current = idx;
      slides.forEach((s, i) => {
        s.classList.toggle('is-active', i === idx);
        s.setAttribute('aria-hidden', i === idx ? 'false' : 'true');
        s.inert = i !== idx;
      });
      root.dataset.kind = slides[idx].dataset.kind;
      root.dataset.tone = slides[idx].dataset.tone || '';
      prev.disabled = idx === 0;
      next.disabled = idx === slides.length - 1;
      if (idx > 0) hint.classList.add('gone');
      try { sessionStorage.setItem(STORE_KEY, String(idx)); } catch { /* storage unavailable */ }
      syncClips();
    }
  }
  const schedule = () => { if (!queued) { queued = true; requestAnimationFrame(update); } };

  story.goTo = (i) => {
    const target = clamp(i, 0, slides.length - 1);
    track.scrollTo({ left: target * track.clientWidth, behavior: reducedMotion() ? 'auto' : 'smooth' });
  };
  // Back to the very start, hidden under the envelope again ("Read again").
  story.reset = () => {
    held = true;
    current = -1;
    track.scrollLeft = 0;
    slides.forEach((s) => s.classList.remove('is-active'));
    hint.classList.remove('gone');
    if (day) day.set(0, false);
    // Videos back to their first frame, which matches the photos the envelope's card copies.
    clips.forEach((clip) => clip?.rewind());
  };
  story.restart = () => story.reset(); // replaced in show() with: reset, then bring the envelope back
  story.jump = (i) => {
    held = false;
    track.scrollLeft = clamp(i, 0, slides.length - 1) * track.clientWidth;
    update();
  };
  // One step forward or back. On the day card this first sails the boat through the stops.
  const step = (dir) => {
    if (day && current === day.slide) {
      const i = day.index + dir;
      if (i >= 0 && i < day.count) { day.set(i); return; }
    }
    story.goTo(current + dir);
  };
  // Every card fits on one screen without scrolling. If a screen is too short for a card,
  // its content is zoomed out just enough to fit (zoom changes layout, so centring still works).
  story.fit = () => {
    if (root.hidden) return;
    for (const s of slides) {
      const inner = s.querySelector('.slide-inner');
      inner.style.zoom = '';
      const cs = getComputedStyle(s);
      const room = s.clientHeight - parseFloat(cs.paddingTop) - parseFloat(cs.paddingBottom);
      const need = inner.offsetHeight;
      if (need > room && room > 0) inner.style.zoom = String(Math.floor((room / need) * 1000) / 1000);
    }
    root.querySelectorAll('.backdrop img, .backdrop video').forEach(placePhoto);
  };
  story.root = root;
  story.count = slides.length;

  track.addEventListener('scroll', schedule, { passive: true });
  prev.addEventListener('click', () => step(-1));
  next.addEventListener('click', () => step(1));
  // Tap anywhere on a card: left third goes back, the rest goes forward. Links and buttons work as usual.
  track.addEventListener('click', (e) => {
    if (e.target.closest('a, button')) return;
    if (String(window.getSelection?.() || '')) return;
    step(e.clientX < window.innerWidth * 0.3 ? -1 : 1);
  });
  // On the day card, sideways swipes sail the boat (the card itself doesn't scroll, see style.css).
  if (day) {
    let sx = 0, sy = 0;
    day.node.addEventListener('touchstart', (e) => { sx = e.touches[0].clientX; sy = e.touches[0].clientY; }, { passive: true });
    day.node.addEventListener('touchend', (e) => {
      const dx = e.changedTouches[0].clientX - sx, dy = e.changedTouches[0].clientY - sy;
      if (Math.abs(dx) > 40 && Math.abs(dx) > Math.abs(dy) * 1.2) step(dx < 0 ? 1 : -1);
    });
  }
  window.addEventListener('resize', () => { story.fit(); story.jump(current); });
  document.fonts?.ready.then(() => story.fit());
  document.addEventListener('keydown', (e) => {
    if (!root.isConnected || root.hidden) return;
    if (e.key === 'ArrowRight' || e.key === 'PageDown') step(1);
    else if (e.key === 'ArrowLeft' || e.key === 'PageUp') step(-1);
  });

  return story;
}

/* ---------- Opening: an envelope addressed to the guest ---------- */

// The card inside the envelope is the cover photo itself: a full-screen copy placed exactly like
// the cover's photo (with the same shade), scaled down and cropped around the boat to card size.
// Opening the envelope scales it back up, so its last frame is the cover, with no jump.
function buildGate(d, coverPhoto, onOpen) {
  const slot = el('div', { class: 'env-slot' });
  const hint = el('p', { class: 'hint' }, 'Tap to open');
  const screen = el('div', { class: 'gate', role: 'button', tabindex: '0', 'aria-label': `Open the invitation for ${d.guest.names}` },
    el('div', { class: 'env-back' }),
    slot,
    el('div', { class: 'env-front' },
      el('p', { class: 'eyebrow' }, 'For'),
      el('p', { class: 'gate-names' }, withAmp(d.guest.names))),
    el('div', { class: 'env-flap' }),
    hint);

  // Copies the cover photo into a full-screen card, then shrinks it into the envelope.
  // Returns the two transforms to animate between, or null if there is no cover photo.
  function makeCard() {
    const src = coverPhoto();
    if (!src?.naturalWidth) return null;
    const img = el('img', { src: src.src, alt: '' });
    for (const k of ['width', 'height', 'left', 'top', 'objectFit']) img.style[k] = src.style[k];
    const sheet = el('div', { class: 'env-sheet', 'aria-hidden': 'true' }, img);
    sheet.style.setProperty('--eb', src.parentElement.style.getPropertyValue('--eb'));
    screen.append(sheet);

    const W = screen.clientWidth, H = screen.clientHeight;
    const g = screen.getBoundingClientRect(), r = slot.getBoundingClientRect();
    const k = r.width / W;                              // card scale
    const ch = r.height / k;                            // card height, in full-screen pixels
    const fy = JSON.parse(src.dataset.focus || '[0.5,0.5]')[1];
    const boatY = parseFloat(src.style.top || 0) + fy * parseFloat(src.style.height || H);
    const cropTop = clamp(boatY - ch / 2, 0, H - ch);   // show the part around the boat
    const x = r.left - g.left, y = r.top - g.top - cropTop * k;
    sheet.style.transition = 'none';
    sheet.style.clipPath = `inset(${cropTop}px 0px ${H - cropTop - ch}px 0px round ${6 / k}px)`;
    sheet.style.transform = `translate(${x}px, ${y}px) scale(${k})`;
    sheet.getBoundingClientRect(); // apply before animating
    sheet.style.transition = '';
    return {
      rise: () => { sheet.style.transform = `translate(${x}px, ${y - r.height * 0.72}px) scale(${k})`; },
      grow: () => { sheet.style.transform = 'translate(0px, 0px) scale(1)'; sheet.style.clipPath = 'inset(0px 0px 0px 0px round 0px)'; },
    };
  }

  const open = async () => {
    if (screen.classList.contains('opening')) return;
    const card = reducedMotion() ? null : makeCard();
    screen.classList.add('opening');
    if (!card) { onOpen(); return; }
    await wait(620);
    screen.classList.add('flap-back');
    card.rise();
    await wait(820);
    screen.classList.add('growing');
    card.grow();
    await wait(950);
    onOpen();
  };
  screen.addEventListener('click', open);
  screen.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); } });
  return screen;
}

/* ---------- Screens ---------- */

const MESSAGES = {
  locked: ['This invitation is private', 'Please open it with the exact link you were sent.'],
  insecure: ['Can’t open here', 'This page has to be opened over https (or on localhost).'],
  offline: ['Couldn’t load the invitation', 'Please check your connection and try again.'],
};

function messageScreen(state) {
  const [title, text] = MESSAGES[state];
  return el('div', { class: 'screen message-screen' },
    el('h1', {}, title),
    rule(),
    el('p', { class: 'body' }, text));
}

async function show() {
  const app = document.getElementById('app');
  const result = await loadInvite();
  if (result.state !== 'open') {
    app.replaceChildren(messageScreen(result.state));
    return;
  }

  const d = result.data;
  const story = buildStory(d);
  let saved = null;
  try { saved = sessionStorage.getItem(STORE_KEY); } catch { /* storage unavailable */ }

  // The invitation is laid out underneath the envelope (hidden by it), so the envelope's card can
  // copy the cover photo's exact position. When the card has grown to fill the screen it looks
  // exactly like the cover; the envelope is removed and the cover's text rises in.
  const showEnvelope = (again) => {
    const gate = buildGate(d, () => story.root.querySelector('.slide--cover .backdrop img'), () => {
      story.jump(0);
      gate.remove();
    });
    if (again) gate.classList.add('again'); // fades in over the last card
    app.append(gate);
    gate.focus({ preventScroll: true });
  };
  // "Read again": the envelope fades back in over the last card (0.5s, see style.css), and once it
  // covers the screen the story behind it goes back to the start, ready to open again.
  story.restart = () => {
    showEnvelope(true);
    setTimeout(story.reset, reducedMotion() ? 0 : 520);
  };

  app.replaceChildren(story.root);
  story.root.classList.add('visible');
  story.fit();
  story.loadClips();

  // Returning within the same tab (e.g. after a reload): skip the opening.
  if (saved !== null) {
    story.jump(Number(saved) || 0);
    return;
  }
  showEnvelope(false);
}

window.addEventListener('hashchange', () => {
  try { sessionStorage.removeItem(STORE_KEY); } catch { /* storage unavailable */ }
  show();
});
show();
