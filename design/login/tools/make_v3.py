"""Writes four quiet sign-in pages, one form with four subtle backgrounds, and a gallery into design/login/v3/."""

import pathlib
import sys

out = pathlib.Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
icons = dict(
    line.split("=", 1) for line in pathlib.Path(__file__).with_name("icons.txt").read_text().splitlines() if line
)
G, GH = icons["GOOGLE"].strip(), icons["GITHUB"].strip()

CSS = r"""
:root { color-scheme: light dark; --accent: #6d5efc; --bg: #fff; --fg: #0a0a0a; --muted: #737373; --line: #e5e5e5;
  --btn: #fff; --btn-hover: #f5f5f5; --dot: 10 10 10;
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
@media (prefers-color-scheme: dark) { :root { --bg: #0a0a0a; --fg: #fafafa; --muted: #a1a1a1; --line: #262626;
  --btn: #0f0f0f; --btn-hover: #1a1a1a; --dot: 255 255 255; } }
* { box-sizing: border-box; }
html, body { height: 100%; }
body { margin: 0; display: grid; place-items: center; padding: 24px; background: var(--bg); color: var(--fg);
  overflow: hidden; -webkit-font-smoothing: antialiased; }
#bg { position: fixed; inset: 0; width: 100%; height: 100%; }
main { position: relative; z-index: 1; width: 100%; max-width: 340px; text-align: center; animation: in .5s ease-out both; }
@keyframes in { from { opacity: 0; transform: translateY(6px); } }
main::before { content: ""; position: absolute; inset: -56px -90px; z-index: -1; pointer-events: none;
  background: radial-gradient(closest-side, var(--bg) 50%, transparent); }
.mark { display: inline-grid; place-items: center; width: 36px; height: 36px; margin-bottom: 16px; border-radius: 9px;
  font-size: 15px; font-weight: 600; background: var(--btn); border: 1px solid var(--line); }
h1 { margin: 0 0 6px; font-size: 22px; line-height: 1.2; letter-spacing: -.02em; font-weight: 600; }
.sub { margin: 0 0 26px; font-size: 14px; color: var(--muted); }
ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; }
.idp { display: flex; align-items: center; justify-content: center; gap: 10px; height: 40px; border-radius: 8px;
  font-size: 14px; font-weight: 500; color: inherit; text-decoration: none; background: var(--btn);
  border: 1px solid var(--line); transition: background .15s, border-color .15s, opacity .2s; }
.idp:hover { background: var(--btn-hover); border-color: color-mix(in srgb, var(--fg) 28%, var(--line)); }
.idp:focus-visible { outline: 2px solid var(--fg); outline-offset: 2px; }
.idp svg { width: 16px; height: 16px; }
.idp .spin { display: none; width: 14px; height: 14px; border-radius: 50%; border: 2px solid var(--line);
  border-top-color: var(--fg); animation: spin .7s linear infinite; }
@keyframes spin { to { transform: rotate(1turn); } }
.going .idp:not(.chosen) { opacity: .4; pointer-events: none; }
.going .chosen svg { display: none; } .going .chosen .spin { display: block; }
footer { margin-top: 26px; font-size: 12px; color: var(--muted); }
footer a { color: inherit; text-underline-offset: 3px; }
@media (prefers-reduced-motion: reduce) { main { animation: none; } }
.settled main { animation: none; }
"""

BODY = """
<body>
%%BG%%
<main>
  <div class="mark" data-initial>E</div>
  <h1>Sign in to <span data-site>Example</span></h1>
  <p class="sub">to continue to <span data-host>app.example.com</span></p>
  <ul>
    <li><a class="idp" href="#" data-name="Google">%%G%%<span class="spin"></span>Continue with Google</a></li>
    <li><a class="idp" href="#" data-name="GitHub">%%GH%%<span class="spin"></span>Continue with GitHub</a></li>
  </ul>
  <footer>Secured by <a href="#">nauth</a></footer>
</main>
"""

JS = r"""
const root = document.documentElement, qs = new URLSearchParams(location.search);
const site = qs.get('name') || 'Example', host = qs.get('host') || 'app.example.com';
if (qs.get('accent')) root.style.setProperty('--accent', qs.get('accent'));
if (qs.has('settled')) root.classList.add('settled');
document.querySelectorAll('[data-site]').forEach(e => e.textContent = site);
document.querySelectorAll('[data-host]').forEach(e => e.textContent = host);
document.querySelectorAll('[data-initial]').forEach(e => e.textContent = site.trim()[0].toUpperCase());
document.title = 'Sign in - ' + site;
const css = n => getComputedStyle(root).getPropertyValue(n).trim();
const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
const P = { x: -9999, y: -9999 };
addEventListener('pointermove', e => { P.x = e.clientX; P.y = e.clientY; });
document.addEventListener('pointerleave', () => { P.x = P.y = -9999; });
for (const a of document.querySelectorAll('.idp')) a.addEventListener('click', e => {
  e.preventDefault();                 // the mockup stays on the page; nauth would navigate here
  a.classList.add('chosen'); document.body.classList.add('going');
  setTimeout(() => { a.classList.remove('chosen'); document.body.classList.remove('going'); }, 1800);
});
function canvas2d(draw) {
  const c = document.getElementById('bg'), x = c.getContext('2d'); let W = 0, H = 0;
  const fit = () => { const d = Math.min(devicePixelRatio, 2); W = c.clientWidth; H = c.clientHeight;
    c.width = W * d; c.height = H * d; x.setTransform(d, 0, 0, d, 0, 0); };
  fit(); addEventListener('resize', fit);
  const frame = now => { x.clearRect(0, 0, W, H); draw(x, W, H, now / 1000); if (!still) requestAnimationFrame(frame); };
  requestAnimationFrame(frame);
}
const hash = (a, b) => { const s = Math.sin(a * 127.1 + b * 311.7) * 43758.5453; return s - Math.floor(s); };
const vnoise = (x, y) => { const i = Math.floor(x), j = Math.floor(y); let f = x - i, g = y - j;
  f = f * f * (3 - 2 * f); g = g * g * (3 - 2 * g);
  return (hash(i, j) * (1 - f) + hash(i + 1, j) * f) * (1 - g) + (hash(i, j + 1) * (1 - f) + hash(i + 1, j + 1) * f) * g; };
"""

# 1. Dots: a still dot grid. Dots near the pointer brighten, and a faint band of light crosses now and then.
DOTS = r"""
let px = -9999, py = -9999;
canvas2d((x, W, H, t) => {
  const dot = css('--dot'), accent = css('--accent'), step = 22;
  px += (P.x - px) * .15; py += (P.y - py) * .15;
  const band = ((t * 160) % (W + H + 1400)) - 300, far = Math.hypot(W, H) / 2;
  for (let gy = step / 2; gy < H; gy += step) for (let gx = step / 2; gx < W; gx += step) {
    const near = Math.exp(-((gx - px) ** 2 + (gy - py) ** 2) / 26000);
    const sweep = Math.exp(-(((gx + gy) - band) ** 2) / 14000) * .16;
    const edge = 1 - .55 * Math.min(1, Math.hypot(gx - W / 2, gy - H / 2) / far) ** 2;
    const a = (.17 + sweep) * edge + near * .5;
    x.fillStyle = near > .25 ? `color-mix(in srgb, ${accent} ${Math.round(near * 60)}%, rgb(${dot} / ${a}))` : `rgb(${dot} / ${a})`;
    const r = 1 + near * .9; x.beginPath(); x.arc(gx, gy, r, 0, 6.2832); x.fill();
  }
});
"""

# 2. Waves: the same grid, with slow soft patches of brighter dots moving across it, like cloud shadows.
WAVES = r"""
canvas2d((x, W, H, t) => {
  const dot = css('--dot'), step = 20;
  for (let gy = step / 2; gy < H; gy += step) for (let gx = step / 2; gx < W; gx += step) {
    let n = vnoise(gx * .0045 + t * .035, gy * .0045 - t * .02) * .65 + vnoise(gx * .011 - t * .03, gy * .011 + 7) * .35;
    n = Math.min(1, Math.max(0, (n - .42) / .3)); n = n * n * (3 - 2 * n);
    const near = Math.exp(-((gx - P.x) ** 2 + (gy - P.y) ** 2) / 30000) * .25;
    x.fillStyle = `rgb(${dot} / ${.06 + n * .3 + near})`;
    const r = .9 + n * .7; x.beginPath(); x.arc(gx, gy, r, 0, 6.2832); x.fill();
  }
});
"""

# 3. Grid: hairlines that fade out towards the edges, with a short light running along one of them now and then.
GRID_CSS = r"""
#bg { -webkit-mask-image: radial-gradient(ellipse 75% 70% at 50% 45%, #000 15%, transparent 78%);
  mask-image: radial-gradient(ellipse 75% 70% at 50% 45%, #000 15%, transparent 78%); }
"""
GRID = r"""
const step = 56, pulses = [];
const spawn = (W, H) => { const h = Math.random() < .5, n = Math.floor(Math.random() * ((h ? H : W) / step));
  pulses.push({ h, at: n * step + .5 + ((h ? H : W) % step) / 2, pos: -160, v: 140 + Math.random() * 160, rev: Math.random() < .5 }); };
let last = 0, next = 0;
canvas2d((x, W, H, t) => {
  const dot = css('--dot'), accent = css('--accent'), dt = Math.min(.05, t - last); last = t;
  const ox = (W % step) / 2 + .5, oy = (H % step) / 2 + .5;
  x.strokeStyle = `rgb(${dot} / .1)`; x.lineWidth = 1; x.beginPath();
  for (let gx = ox; gx < W; gx += step) { x.moveTo(gx, 0); x.lineTo(gx, H); }
  for (let gy = oy; gy < H; gy += step) { x.moveTo(0, gy); x.lineTo(W, gy); }
  x.stroke();
  if (t > next && pulses.length < 5) { spawn(W, H); next = t + .6 + Math.random() * 1.4; }
  for (let i = pulses.length - 1; i >= 0; i--) {
    const p = pulses[i], len = p.h ? W : H; p.pos += p.v * dt;
    if (p.pos > len + 160) { pulses.splice(i, 1); continue; }
    const a = p.rev ? len - p.pos : p.pos, b = p.rev ? a + 150 : a - 150;
    const g = p.h ? x.createLinearGradient(a, 0, b, 0) : x.createLinearGradient(0, a, 0, b);
    g.addColorStop(0, `color-mix(in srgb, ${accent} 55%, rgb(${dot} / .75))`); g.addColorStop(1, `rgb(${dot} / 0)`);
    x.strokeStyle = g; x.beginPath();
    if (p.h) { x.moveTo(a, p.at); x.lineTo(b, p.at); } else { x.moveTo(p.at, a); x.lineTo(p.at, b); }
    x.stroke();
  }
});
"""

# 4. Haze: no script. Film grain over two very faint patches of light that drift slowly.
HAZE_CSS = r"""
main::before { display: none; }
.haze { position: fixed; inset: -20%; pointer-events: none; }
.haze i { position: absolute; border-radius: 50%; filter: blur(90px); }
.haze i:nth-child(1) { left: 28%; top: 8%; width: 44%; height: 46%;
  background: color-mix(in srgb, var(--accent) 11%, transparent); animation: drift1 26s ease-in-out infinite alternate; }
.haze i:nth-child(2) { left: 46%; top: 44%; width: 36%; height: 40%; background: rgb(var(--dot) / 5%);
  animation: drift2 34s ease-in-out infinite alternate; }
@keyframes drift1 { to { transform: translate(9%, 7%) scale(1.12); } }
@keyframes drift2 { to { transform: translate(-12%, -9%) scale(.9); } }
.grain { position: fixed; inset: 0; pointer-events: none; opacity: .16;
  background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='240' height='240'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.85' numOctaves='2' stitchTiles='stitch'/%3E%3CfeColorMatrix values='0 0 0 0 .5 0 0 0 0 .5 0 0 0 0 .5 0 0 0 .55 0'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)'/%3E%3C/svg%3E"); }
@media (prefers-reduced-motion: reduce) { .haze i { animation: none; } }
"""

CANVAS = '<canvas id="bg"></canvas>'
pages = {
    "dots": ("Dots", "A still grid of faint dots. Dots near the pointer brighten, and a soft band of light crosses the "
             "page every few seconds.", "", CANVAS, DOTS),
    "waves": ("Waves", "The same grid, with slow patches of brighter dots moving across it, like cloud shadows.",
              "", CANVAS, WAVES),
    "grid": ("Grid", "Hairlines that fade out towards the edges. Now and then a short light runs along one of them.",
             GRID_CSS, CANVAS, GRID),
    "haze": ("Haze", "No script at all: film grain over two very faint patches of light that drift slowly. "
             "One of them carries a trace of the accent colour.", HAZE_CSS,
             '<div class="haze"><i></i><i></i></div><div class="grain"></div>', ""),
}

for name, (_, _, css, bg, js) in pages.items():
    body = BODY.replace("%%BG%%", bg).replace("%%G%%", G).replace("%%GH%%", GH)
    (out / f"{name}.html").write_text(
        '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>Sign in</title>\n'
        f"<style>{CSS}{css}</style>\n</head>{body}<script>{JS}{js}</script>\n</body>\n</html>\n"
    )

v2 = (out.parent / "v2" / "index.html").read_text()
head, rest = v2.split("<h1>", 1)
_, tail = rest.split('<div class="bar">', 1)
bar, script = tail.split("</div>\n", 1)
script = script[script.index("<script>") :]
sections = "\n".join(
    f'<section><h2>{t}</h2><p>{d}</p><iframe data-src="{n}.html" title="{t}"></iframe>'
    f'<a data-href="{n}.html" target="_blank">Open on its own</a></section>'
    for n, (t, d, *_) in pages.items()
)
(out / "index.html").write_text(
    head.replace("nauth sign-in concepts", "nauth sign-in: quiet options")
    + "<h1>nauth sign-in: quiet options</h1>\n"
    '<p class="lead">One plain form, in the style of the Vercel and Logfire sign-in pages, over four subtle backgrounds. '
    "Move the pointer over each one. The accent colour is only used in small traces.</p>\n"
    + '<div class="bar">' + bar + "</div>\n" + sections + "\n" + script
)
print("wrote", len(pages), "pages")
