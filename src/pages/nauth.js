// The only script nauth's pages load: the theme switch, the moving dots behind the page, and the spinner on a
// sign-in button. The pages work without it.
(() => {
  const root = document.documentElement, KEY = 'nauth-theme';
  let saved = null;
  try { saved = localStorage.getItem(KEY); } catch {}
  // set before the page is drawn, so a saved theme does not flash the other one first
  if (saved === 'light' || saved === 'dark') root.dataset.theme = saved;
  root.classList.add('js');
  const prefersDark = matchMedia('(prefers-color-scheme: dark)');
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const isDark = () => (root.dataset.theme ? root.dataset.theme === 'dark' : prefersDark.matches);

  const hash = (a, b) => { const s = Math.sin(a * 127.1 + b * 311.7) * 43758.5453; return s - Math.floor(s); };
  // smooth noise in 0..1
  const noise = (x, y) => {
    const i = Math.floor(x), j = Math.floor(y);
    let f = x - i, g = y - j;
    f = f * f * (3 - 2 * f); g = g * g * (3 - 2 * g);
    return (hash(i, j) * (1 - f) + hash(i + 1, j) * f) * (1 - g) + (hash(i, j + 1) * (1 - f) + hash(i + 1, j + 1) * f) * g;
  };

  // The land of a world map in the Equal Earth projection, which keeps areas in proportion: 120 by 52 square
  // cells across the whole width of the map, from 84N to 58S, one bit a cell, from Natural Earth's 1:110m land
  // (public domain).
  const MAP_COLS = 120, MAP_ROWS = 52;
  const MAP = Uint8Array.from(atob(
    'AAAAAADu/wAAAAAAAAAAAAAAAA4HfwAAwb8QAAAAAADA/38ZPwAf/v//HwAAAADk//8Mg4D9////fwAAAAD4/x8CAeD+////ZwAAAAAQ/h8PAID8////MAAAAAAA/L8fAEj+////YAAAAAAA/r8fAOj/////BwAAAAAA/v8TAPD/////DwAAAAAA/v8DAPD/+///BwAAAAAA//8AALwO+///JwAAAACA/38AAA719///AwAAAACA/x8AAA709/9/AgAAAACA/x8AAHSA////ZAAAAAAA/w8AAH6A////AQAAAAAA/gcAAP7/////AwAAAAAAPwQAAP//9///AwAAAAAAHgQAgP9/z///AwAAAAAAHAAAgP9/f/z/BwAAAAAAnAAAgP//fvj8AAAAAAAA3BAAgP//fnA8AAAAAAAAeAAAgP//PXB4CAAAAAAAwAEAwP//DTDwAAAAAAAAgAAAgP//AyDQAAAAAAAAAPkAgP//HyAAAAAAAAAAAPwAAP//H0AAIAAAAAAAAPwDAM7/DwAgBAAAAAAAAPwHAID/DwAQBAAAAAAAAPwHAID/BwAgFwAAAAAAAP4fAID/AwBgBwEAAAAAAP5/AAD/AQBABA8AAAAAAP7/AAD/AQAAABwAAAAAAPz/AAD/AQAAAxwAAAAAAPz/AAD/AQAAAAAAAAAAAPj/AAD/AQAAgAEAAAAAAPh/AAD/AQAA4AQAAAAAAPB/AAD/DQAA8A0AAAAAAOB/AAD/DAAA+A8AAAAAAOB/AAB/DAAA/g8AAAAAAOAfAAB+BAAA/w8AAAAAAMAfAAA+AAAA/x8AAAAAAMAfAAA+AAAA/w8AAAAAAMAPAAAeAAAA/w8AAAAAAMAPAAAMAACAwwMAAAAAAMAHAAAAAAAAwAMAAAAAAMAHAAAAAAAAwAABAAAAAMABAAAAAAAAAIAAAAAAAIABAAAAAAAAAAAAAAAAAIABAAAAAAAAAAAAAAAAAIABAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAACAAAAAAAAAAAA'
  ), c => c.charCodeAt(0));
  const isLand = (c, r) => c >= 0 && c < MAP_COLS && r >= 0 && r < MAP_ROWS && (MAP[(r * MAP_COLS + c) >> 3] >> ((r * MAP_COLS + c) & 7)) & 1;

  addEventListener('DOMContentLoaded', () => {
    // a grid of dots that makes a rough map of the world: land is brighter than sea. Slow patches of brighter dots
    // move across it, and dots near the pointer brighten
    const canvas = document.createElement('canvas');
    canvas.className = 'dots';
    canvas.setAttribute('aria-hidden', 'true');
    document.body.prepend(canvas);
    const ctx = canvas.getContext('2d'), STEP = 16, pointer = { x: -9999, y: -9999 };
    let W = 0, H = 0, dot = '255 255 255', queued = false, cols = 0, land = new Float32Array(0);
    const fit = () => {
      const d = Math.min(devicePixelRatio || 1, 2);
      W = canvas.clientWidth; H = canvas.clientHeight;
      canvas.width = W * d; canvas.height = H * d;
      ctx.setTransform(d, 0, 0, d, 0, 0);
      // the map fills the width, or most of the height on a tall screen, and is centred; each dot takes the share
      // of land in the part of the map it covers
      const cell = Math.max(W / MAP_COLS, (H * .8) / MAP_ROWS), ox = (W - cell * MAP_COLS) / 2, oy = (H - cell * MAP_ROWS) / 2;
      cols = Math.ceil(W / STEP);
      const rows = Math.ceil(H / STEP);
      land = new Float32Array(cols * rows);
      for (let j = 0; j < rows; j++) {
        for (let i = 0; i < cols; i++) {
          const c0 = Math.floor((i * STEP - ox) / cell), c1 = Math.max(c0, Math.ceil(((i + 1) * STEP - ox) / cell) - 1);
          const r0 = Math.floor((j * STEP - oy) / cell), r1 = Math.max(r0, Math.ceil(((j + 1) * STEP - oy) / cell) - 1);
          let on = 0;
          for (let r = r0; r <= r1; r++) for (let c = c0; c <= c1; c++) on += isLand(c, r);
          land[j * cols + i] = on / ((r1 - r0 + 1) * (c1 - c0 + 1));
        }
      }
    };
    const colours = () => { dot = getComputedStyle(root).getPropertyValue('--dot').trim() || dot; };
    const draw = now => {
      queued = false;
      const t = now / 1000;
      ctx.clearRect(0, 0, W, H);
      for (let j = 0, y = STEP / 2; y < H; y += STEP, j++) {
        for (let i = 0, x = STEP / 2; x < W; x += STEP, i++) {
          const l = land[j * cols + i];
          let n = noise(x * .0045 + t * .035, y * .0045 - t * .02) * .65 + noise(x * .011 - t * .03, y * .011 + 7) * .35;
          n = Math.min(1, Math.max(0, (n - .42) / .3));
          n = n * n * (3 - 2 * n);
          const near = Math.exp(-((x - pointer.x) ** 2 + (y - pointer.y) ** 2) / 30000) * .25;
          ctx.fillStyle = `rgb(${dot} / ${.045 + l * .2 + n * (.05 + l * .26) + near})`;
          ctx.beginPath();
          ctx.arc(x, y, .8 + l * .45 + n * .45, 0, 6.2832);
          ctx.fill();
        }
      }
      if (!still) frame();
    };
    const frame = () => { if (!queued) { queued = true; requestAnimationFrame(draw); } };
    fit(); colours(); frame();
    addEventListener('resize', () => { fit(); frame(); });
    addEventListener('pointermove', e => { pointer.x = e.clientX; pointer.y = e.clientY; if (still) frame(); });
    document.addEventListener('pointerleave', () => { pointer.x = pointer.y = -9999; });
    prefersDark.addEventListener('change', () => { colours(); label(); frame(); });

    // the theme switch: hidden in the page, shown here since it needs this script
    const button = document.querySelector('.theme');
    const label = () => {
      if (button) button.setAttribute('aria-label', isDark() ? 'Switch to light mode' : 'Switch to dark mode');
    };
    if (button) {
      button.hidden = false;
      label();
      button.addEventListener('click', () => {
        const theme = isDark() ? 'light' : 'dark';
        root.dataset.theme = theme;
        try { localStorage.setItem(KEY, theme); } catch {}
        colours(); label(); frame();
      });
    }

    // a spinner on the sign-in button that was chosen, while the browser goes to the provider
    for (const a of document.querySelectorAll('.actions a.button')) {
      a.addEventListener('click', () => { a.classList.add('chosen'); document.body.classList.add('going'); });
    }
    // coming back with the back button restores the page as it was left
    addEventListener('pageshow', () => {
      document.body.classList.remove('going');
      for (const a of document.querySelectorAll('.chosen')) a.classList.remove('chosen');
    });
  });
})();
