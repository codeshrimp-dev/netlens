// A page that rebuilds itself swaps in a new copy whose cards fill in a moment later. Without help the empty
// cards collapse and what sits below them jumps up and back down. `measureHeights` notes how tall every
// visible card of the old copy is; `holdHeights` keeps the same card of the new copy at least that tall
// until its content has come in (or for a few seconds at most), so a refresh looks like nothing moved.
// Cards are matched by their data-card (or data-hold) value.

const KEY = (el) => el.dataset.card || el.dataset.hold;

export function measureHeights(root) {
  const out = new Map();
  if (!root) return out;
  for (const el of root.querySelectorAll("[data-card], [data-hold]")) {
    const key = KEY(el);
    const height = el.offsetHeight;          // 0 for a card on a hidden tab: nothing to hold there
    if (key && height > 0 && !out.has(key)) out.set(key, height);
  }
  return out;
}

export function holdHeights(root, heights, { maxMs = 4000, settleMs = 600 } = {}) {
  if (!root || !heights || !heights.size) return () => {};
  const held = [];
  for (const el of root.querySelectorAll("[data-card], [data-hold]")) {
    const height = heights.get(KEY(el));
    if (!height || held.some((x) => x.el.contains(el))) continue;      // the outer card holds the room for what is inside it
    el.style.minHeight = `${height}px`;
    el.classList.add("holding");                // an empty card is normally hidden: not while it keeps its room
    held.push({ el, height, timer: null });
  }
  const contentHeight = (el) => { let total = 0; for (const c of el.children) total += c.offsetHeight; return total; };
  const release = (x) => { if (x.done) return; x.done = true; clearTimeout(x.timer); x.el.style.minHeight = ""; x.el.classList.remove("holding"); };
  // a card is let go when its content is as tall as before, or when it has had content for a moment (it may simply be shorter now)
  const check = () => {
    for (const x of held) {
      if (x.done || !x.el.children.length) continue;
      if (contentHeight(x.el) >= x.height - 2) release(x);
      else if (!x.timer) x.timer = setTimeout(() => release(x), settleMs);
    }
    if (held.every((x) => x.done)) stop();
  };
  const observer = typeof ResizeObserver === "function" ? new ResizeObserver(check) : null;
  const mutations = new MutationObserver(check);
  for (const x of held) {
    mutations.observe(x.el, { childList: true, subtree: true });
    if (observer) for (const c of x.el.children) observer.observe(c);
  }
  const watchNew = new MutationObserver((list) => { if (observer) for (const m of list) for (const n of m.addedNodes) if (n.nodeType === 1) observer.observe(n); });
  for (const x of held) watchNew.observe(x.el, { childList: true });
  const limit = setTimeout(() => stop(), maxMs);
  function stop() {
    clearTimeout(limit);
    mutations.disconnect();
    watchNew.disconnect();
    if (observer) observer.disconnect();
    for (const x of held) release(x);
  }
  check();
  return stop;
}

// Resolves when a copy of a page that is built out of sight has filled in: every promise in `pending` (the cards
// it waits for) has settled, nothing in it is still loading (aria-busy, set by a graph while it fetches) and it
// has not changed for `quietMs`. Never later than `maxMs`, so a slow card cannot hold the page back for ever.
export function whenSettled(root, pending = [], { quietMs = 150, maxMs = 6000 } = {}) {
  return new Promise((resolve) => {
    let quiet = null, done = false, cardsIn = false;
    const finish = () => { if (done) return; done = true; clearTimeout(quiet); clearTimeout(limit); clearInterval(poll); changes.disconnect(); resolve(); };
    const check = () => {
      clearTimeout(quiet);
      if (!cardsIn || root.querySelector('[aria-busy="true"]')) return;
      quiet = setTimeout(() => { if (!root.querySelector('[aria-busy="true"]')) finish(); }, quietMs);
    };
    const changes = new MutationObserver(check);
    changes.observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ["aria-busy"], characterData: true });
    const limit = setTimeout(finish, maxMs);
    const poll = setInterval(check, 500);          // a promise added to `pending` while waiting is caught up with here
    let seen = 0;
    const waitAll = () => {
      seen = pending.length;
      Promise.allSettled(pending.slice()).then(() => { if (pending.length > seen) waitAll(); else { cardsIn = true; check(); } });
    };
    waitAll();
  });
}
