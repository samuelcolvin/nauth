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

  addEventListener('DOMContentLoaded', () => {
    // a grid of faint dots; slow patches of brighter ones move across it, and those near the pointer brighten
    const canvas = document.createElement('canvas');
    canvas.className = 'dots';
    canvas.setAttribute('aria-hidden', 'true');
    document.body.prepend(canvas);
    const ctx = canvas.getContext('2d'), STEP = 20, pointer = { x: -9999, y: -9999 };
    let W = 0, H = 0, dot = '255 255 255', queued = false;
    const fit = () => {
      const d = Math.min(devicePixelRatio || 1, 2);
      W = canvas.clientWidth; H = canvas.clientHeight;
      canvas.width = W * d; canvas.height = H * d;
      ctx.setTransform(d, 0, 0, d, 0, 0);
    };
    const colours = () => { dot = getComputedStyle(root).getPropertyValue('--dot').trim() || dot; };
    const draw = now => {
      queued = false;
      const t = now / 1000;
      ctx.clearRect(0, 0, W, H);
      for (let y = STEP / 2; y < H; y += STEP) {
        for (let x = STEP / 2; x < W; x += STEP) {
          let n = noise(x * .0045 + t * .035, y * .0045 - t * .02) * .65 + noise(x * .011 - t * .03, y * .011 + 7) * .35;
          n = Math.min(1, Math.max(0, (n - .42) / .3));
          n = n * n * (3 - 2 * n);
          const near = Math.exp(-((x - pointer.x) ** 2 + (y - pointer.y) ** 2) / 30000) * .25;
          ctx.fillStyle = `rgb(${dot} / ${.06 + n * .3 + near})`;
          ctx.beginPath();
          ctx.arc(x, y, .9 + n * .7, 0, 6.2832);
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
