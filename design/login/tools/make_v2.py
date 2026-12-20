"""Writes three animated sign-in concepts and a gallery into design/login/v2/."""

import pathlib
import sys

out = pathlib.Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
icons = dict(
    line.split("=", 1) for line in pathlib.Path(__file__).with_name("icons.txt").read_text().splitlines() if line
)
G, GH = icons["GOOGLE"].strip(), icons["GITHUB"].strip()

CSS = r"""
:root { color-scheme: light dark; --accent: #6d5efc; --bg: #f7f7fa; --fg: #0c0c12; --muted: #63636f;
  --line: rgb(12 12 18 / 10%); --glass: rgb(255 255 255 / 62%); --hi: rgb(255 255 255 / 90%);
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
@media (prefers-color-scheme: dark) { :root { --bg: #07070a; --fg: #f5f5f7; --muted: #8e8e9c;
  --line: rgb(255 255 255 / 9%); --glass: rgb(22 22 28 / 55%); --hi: rgb(255 255 255 / 10%); } }
* { box-sizing: border-box; }
html, body { height: 100%; }
body { margin: 0; display: grid; place-items: center; padding: 24px; background: var(--bg); color: var(--fg);
  overflow: hidden; -webkit-font-smoothing: antialiased; }
#bg { position: fixed; inset: 0; width: 100%; height: 100%; z-index: 0; }
.grain { position: fixed; inset: 0; z-index: 1; pointer-events: none; opacity: .22; mix-blend-mode: overlay;
  background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='220' height='220'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.9' numOctaves='2' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)'/%3E%3C/svg%3E"); }
main { position: relative; z-index: 2; width: 100%; max-width: 380px; text-align: center; }
main > * { animation: rise .7s cubic-bezier(.2, .7, .2, 1) both; }
main > :nth-child(1) { animation-delay: .05s; } main > :nth-child(2) { animation-delay: .12s; }
main > :nth-child(3) { animation-delay: .18s; } main > :nth-child(4) { animation-delay: .26s; }
main > :nth-child(5) { animation-delay: .34s; } main > :nth-child(6) { animation-delay: .42s; }
@keyframes rise { from { opacity: 0; transform: translateY(14px); filter: blur(6px); } }
.mark { position: relative; display: inline-grid; place-items: center; width: 60px; height: 60px; margin-bottom: 22px;
  border-radius: 18px; font-size: 26px; font-weight: 700; color: #fff; overflow: hidden;
  background: linear-gradient(145deg, color-mix(in srgb, var(--accent) 80%, #fff), var(--accent) 45%,
    color-mix(in srgb, var(--accent) 65%, #000));
  box-shadow: inset 0 1px 0 rgb(255 255 255 / 45%), inset 0 -8px 16px rgb(0 0 0 / 18%),
    0 12px 36px -10px var(--accent), 0 0 0 1px rgb(0 0 0 / 12%); }
.mark::after { content: ""; position: absolute; inset: -40% -80%; transform: translateX(-70%) rotate(20deg);
  background: linear-gradient(90deg, transparent 40%, rgb(255 255 255 / 55%) 50%, transparent 60%);
  animation: sheen 5.5s ease-in-out 1.2s infinite; }
@keyframes sheen { 0%, 60% { transform: translateX(-70%) rotate(20deg); } 100% { transform: translateX(70%) rotate(20deg); } }
h1 { margin: 0 0 10px; font-size: 30px; line-height: 1.12; letter-spacing: -.035em; font-weight: 680; text-wrap: balance; }
.host { display: inline-flex; align-items: center; gap: 7px; margin: 0 0 30px; padding: 5px 11px 5px 9px;
  border-radius: 999px; font-size: 13px; color: var(--muted); background: var(--glass);
  box-shadow: 0 0 0 1px var(--line); backdrop-filter: blur(14px); }
.host i { width: 7px; height: 7px; border-radius: 50%; background: #34d399; box-shadow: 0 0 0 3px rgb(52 211 153 / 22%); }
ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; }
.idp { --x: 50%; --y: 50%; position: relative; display: flex; align-items: center; gap: 12px; height: 54px;
  padding: 0 14px 0 18px; border-radius: 15px; color: inherit; text-decoration: none; font-size: 15px; font-weight: 560;
  background: var(--glass); backdrop-filter: blur(18px) saturate(140%);
  box-shadow: inset 0 1px 0 var(--hi), 0 0 0 1px var(--line), 0 10px 30px -18px rgb(0 0 0 / 50%);
  transition: transform .18s cubic-bezier(.2, .7, .2, 1), opacity .3s, filter .3s; }
.idp::before { content: ""; position: absolute; inset: 0; border-radius: inherit; padding: 1.5px; opacity: 0;
  background: radial-gradient(150px circle at var(--x) var(--y), var(--accent), transparent 72%);
  -webkit-mask: linear-gradient(#000 0 0) content-box, linear-gradient(#000 0 0); -webkit-mask-composite: xor;
  mask-composite: exclude; transition: opacity .25s; pointer-events: none; }
.idp::after { content: ""; position: absolute; inset: 0; border-radius: inherit; opacity: 0; pointer-events: none;
  background: radial-gradient(220px circle at var(--x) var(--y), color-mix(in srgb, var(--accent) 16%, transparent),
    transparent 70%); transition: opacity .25s; }
.idp:hover, .idp:focus-visible { transform: translateY(-1px); outline: none; }
.idp:hover::before, .idp:hover::after, .idp:focus-visible::before, .idp:focus-visible::after { opacity: 1; }
.idp:active { transform: scale(.985); }
.idp .label { flex: 1; text-align: left; }
.idp .last { font-size: 11px; font-weight: 600; letter-spacing: .02em; padding: 3px 7px; border-radius: 999px;
  color: var(--accent); background: color-mix(in srgb, var(--accent) 14%, transparent); }
.idp kbd { display: grid; place-items: center; width: 24px; height: 24px; border-radius: 7px; font: 600 11px ui-monospace,
  "SF Mono", Menlo, monospace; color: var(--muted); box-shadow: 0 0 0 1px var(--line), 0 1px 0 var(--line); }
.idp .spin { display: none; width: 18px; height: 18px; border-radius: 50%; border: 2px solid var(--line);
  border-top-color: var(--accent); animation: spin .7s linear infinite; margin: 3px; }
@keyframes spin { to { transform: rotate(1turn); } }
.going .idp:not(.chosen) { opacity: .28; filter: blur(1px); pointer-events: none; }
.going .chosen kbd, .going .chosen .last { display: none; } .going .chosen .spin { display: block; }
.going .chosen::before { opacity: 1; }
.status { height: 20px; margin: 18px 0 0; font-size: 13px; color: var(--muted); opacity: 0; transition: opacity .3s; }
.going .status { opacity: 1; }
footer { margin-top: 26px; font-size: 12px; color: var(--muted); }
footer a { color: inherit; text-underline-offset: 3px; }
@media (hover: none) { .idp kbd { display: none; } }
.settled main > * { animation: none; }
@media (prefers-reduced-motion: reduce) { main > *, .mark::after { animation: none; } }
"""

BODY = """
<body>
%%BG%%
<main>
  %%MARK%%
  <h1>Sign in to <span data-site>Example</span></h1>
  <p class="host"><i></i><span data-host>app.example.com</span></p>
  <ul>
    <li><a class="idp" href="#" data-key="g" data-name="Google">%%G%%<span class="label">Continue with Google</span><kbd>G</kbd><span class="spin"></span></a></li>
    <li><a class="idp" href="#" data-key="h" data-name="GitHub">%%GH%%<span class="label">Continue with GitHub</span><kbd>H</kbd><span class="spin"></span></a></li>
  </ul>
  <p class="status" aria-live="polite"></p>
  <footer>Secured by <a href="#">nauth</a></footer>
</main>
"""

# Shared behaviour. In nauth the site name and accent come from the template; here they can also come from the URL.
JS = r"""
const root = document.documentElement, qs = new URLSearchParams(location.search);
const site = qs.get('name') || 'Example', host = qs.get('host') || 'app.example.com';
if (qs.get('accent')) root.style.setProperty('--accent', qs.get('accent'));
const accentHex = getComputedStyle(root).getPropertyValue('--accent').trim();
document.querySelectorAll('[data-site]').forEach(e => e.textContent = site);
document.querySelectorAll('[data-host]').forEach(e => e.textContent = host);
document.querySelectorAll('[data-initial]').forEach(e => e.textContent = site.trim()[0].toUpperCase());
document.title = 'Sign in - ' + site;
if (qs.has('settled')) root.classList.add('settled');
const rgb = h => { h = h.replace('#', ''); if (h.length === 3) h = [...h].map(c => c + c).join('');
  return [0, 2, 4].map(i => parseInt(h.slice(i, i + 2), 16) / 255); };
const accent = rgb(accentHex);
let seed = 0; for (const c of site) seed = (seed * 31 + c.charCodeAt(0)) % 9973;
const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
const darkMq = matchMedia('(prefers-color-scheme: dark)');
const S = { mx: .5, my: .5, px: innerWidth / 2, py: innerHeight / 2, boost: 0, hover: null, burst: null };
addEventListener('pointermove', e => { S.px = e.clientX; S.py = e.clientY; S.mx = e.clientX / innerWidth; S.my = e.clientY / innerHeight; });
const idps = [...document.querySelectorAll('.idp')];
for (const a of idps) {
  a.addEventListener('pointermove', e => { const r = a.getBoundingClientRect();
    a.style.setProperty('--x', e.clientX - r.left + 'px'); a.style.setProperty('--y', e.clientY - r.top + 'px'); });
  a.addEventListener('pointerenter', () => S.hover = a.dataset.name);
  a.addEventListener('pointerleave', () => S.hover = null);
  a.addEventListener('focus', () => S.hover = a.dataset.name);
  a.addEventListener('blur', () => S.hover = null);
  a.addEventListener('click', e => {
    e.preventDefault();               // the mockup stays on the page; nauth would navigate here
    if (document.body.classList.contains('going')) return;
    const r = a.getBoundingClientRect();
    S.burst = { x: r.left + r.width / 2, y: r.top + r.height / 2, t: performance.now() };
    S.boost = 1; a.classList.add('chosen'); document.body.classList.add('going');
    document.querySelector('.status').textContent = 'Taking you to ' + a.dataset.name + '…';
    try { localStorage.setItem('nauth-last', a.dataset.name); } catch {}
    window.onGo && window.onGo(a);
    setTimeout(() => { document.body.classList.remove('going'); a.classList.remove('chosen'); S.boost = 0;
      window.onBack && window.onBack(); }, 2600);
  });
}
try { const last = localStorage.getItem('nauth-last'); const a = idps.find(a => a.dataset.name === last);
  if (a) { const b = document.createElement('span'); b.className = 'last'; b.textContent = 'Last used';
    a.insertBefore(b, a.querySelector('kbd')); } } catch {}
addEventListener('keydown', e => { if (e.metaKey || e.ctrlKey || e.altKey) return;
  const a = idps.find(a => a.dataset.key === e.key.toLowerCase()); if (a) a.click(); });
function gl2(canvas, frag, scale) {
  const gl = canvas.getContext('webgl2', { premultipliedAlpha: true, antialias: false }); if (!gl) return null;
  const sh = (t, s) => { const o = gl.createShader(t); gl.shaderSource(o, s); gl.compileShader(o);
    if (!gl.getShaderParameter(o, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(o)); return o; };
  const p = gl.createProgram();
  gl.attachShader(p, sh(gl.VERTEX_SHADER, '#version 300 es\nin vec2 a;void main(){gl_Position=vec4(a,0,1);}'));
  gl.attachShader(p, sh(gl.FRAGMENT_SHADER, frag)); gl.bindAttribLocation(p, 0, 'a'); gl.linkProgram(p); gl.useProgram(p);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
  const u = n => gl.getUniformLocation(p, n);
  const fit = () => { const w = Math.round(canvas.clientWidth * scale), h = Math.round(canvas.clientHeight * scale);
    if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; gl.viewport(0, 0, w, h); } };
  return { gl, u, fit, draw: () => gl.drawArrays(gl.TRIANGLES, 0, 3) };
}
const NOISE = `
float hash(vec2 p){p=fract(p*vec2(123.34,456.21));p+=dot(p,p+45.32);return fract(p.x*p.y);}
float noise(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);
  return mix(mix(hash(i),hash(i+vec2(1,0)),f.x),mix(hash(i+vec2(0,1)),hash(i+vec2(1,1)),f.x),f.y);}
float fbm(vec2 p){float a=.5,s=0.;for(int i=0;i<5;i++){s+=a*noise(p);p=p*2.03+vec2(17.,9.);a*=.5;}return s;}`;
"""

MARK = '<div class="mark" data-initial>E</div>'

# 1. Silk: slow folds of cloth in the accent colour, lit from the pointer.
SILK_JS = r"""
const c = document.getElementById('bg');
const g = gl2(c, `#version 300 es
precision highp float;
uniform vec2 R; uniform float T, D, S; uniform vec2 M; uniform vec3 A; out vec4 o;` + NOISE + `
float sn(vec2 p){return .65*noise(p)+.35*noise(p*1.9+11.);}
float height(vec2 p){
  float t=T*.045;
  p=mat2(.82,-.57,.57,.82)*p; vec2 q=p*vec2(1.,.5);
  vec2 w=vec2(sn(q*.7+S+t),sn(q*.7+S+9.3-t));
  float h=sn(q*.8+1.9*w+vec2(0.,t*.4));
  return .5+.5*sin(h*11.+q.x*2.4);
}
void main(){
  vec2 p=(gl_FragCoord.xy-.5*R)/R.y;
  float e=.004, h=height(p), hx=height(p+vec2(e,0)), hy=height(p+vec2(0,e));
  vec3 n=normalize(vec3((h-hx)/e*.16,(h-hy)/e*.16,1.));
  vec3 l=normalize(vec3((M.x-.5)*1.8+.35,(.5-M.y)*1.8+.45,.75));
  float diff=clamp(dot(n,l),0.,1.);
  float spec=pow(clamp(dot(reflect(-l,n),vec3(0,0,1)),0.,1.),22.);
  vec3 dark=mix(vec3(.02),A*.75,.25+.45*h)*(.08+1.3*diff*diff)+spec*.55*mix(vec3(1),A,.35);
  vec3 lite=mix(vec3(.985),mix(vec3(1),A,.38),.6*h)*(.8+.28*diff)+spec*.12;
  vec3 col=mix(lite,dark,D);
  float calm=smoothstep(.12,.7,length(p*vec2(.85,1.15)));   // keep the middle quiet for the text
  col=mix(mix(vec3(.97),vec3(.025),D),col,.42+.58*calm);
  o=vec4(col,1.);
}`, Math.min(devicePixelRatio, 1.5) * .6);
if (g) {
  let time = seed, last = performance.now(), sp = 1, mx = .5, my = .5;
  const frame = now => {
    const dt = Math.min(.05, (now - last) / 1000); last = now;
    sp += ((1 + S.boost * 9) - sp) * .06; time += dt * sp;
    mx += (S.mx - mx) * .05; my += (S.my - my) * .05;
    g.fit(); const gl = g.gl;
    gl.uniform2f(g.u('R'), c.width, c.height); gl.uniform1f(g.u('T'), time); gl.uniform1f(g.u('S'), seed * .37);
    gl.uniform1f(g.u('D'), darkMq.matches ? 1 : 0); gl.uniform2f(g.u('M'), mx, my); gl.uniform3fv(g.u('A'), accent);
    g.draw(); if (!still) requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}
"""

# 2. Halftone: the site's name as a field of dots, with waves through it and a bulge under the pointer.
HALF_JS = r"""
const c = document.getElementById('bg'), x = c.getContext('2d');
let cells = [], W = 0, H = 0;
const STEP = 13;
function build() {
  const dpr = Math.min(devicePixelRatio, 2); W = c.clientWidth; H = c.clientHeight;
  c.width = W * dpr; c.height = H * dpr; x.setTransform(dpr, 0, 0, dpr, 0, 0);
  const o = document.createElement('canvas'); o.width = W; o.height = H; const ox = o.getContext('2d', { willReadFrequently: true });
  let fs = 400; ox.font = `900 ${fs}px ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif`;
  fs *= (W * 1.06) / ox.measureText(site).width; fs = Math.min(fs, H * .4);
  ox.font = `900 ${fs}px ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif`;
  ox.textAlign = 'center'; ox.textBaseline = 'alphabetic'; ox.fillText(site, W / 2, H - fs * .03);
  const d = ox.getImageData(0, 0, W, H).data; cells = [];
  for (let gy = STEP / 2; gy < H; gy += STEP) for (let gx = STEP / 2; gx < W; gx += STEP)
    cells.push([gx, gy, d[((gy | 0) * W + (gx | 0)) * 4 + 3] > 128 ? 1 : 0, Math.sin(gx * 12.9898 + gy * 78.233 + seed) * 43758.5453 % 1]);
}
build(); addEventListener('resize', build);
let px = innerWidth / 2, py = innerHeight / 2;
function frame(now) {
  const t = now / 1000, dark = darkMq.matches; px += (S.px - px) * .12; py += (S.py - py) * .12;
  x.clearRect(0, 0, W, H);
  const cx = W / 2, cy = H * .47, b = S.burst, bt = b ? (now - b.t) / 1000 : 9;
  for (let pass = 0; pass < 2; pass++) {
    x.beginPath();
    for (const [gx, gy, on, ph] of cells) {
      if (on !== pass) continue;
      const wave = .5 + .5 * Math.sin(gx * .011 + gy * .019 - t * (1.1 + S.boost * 3) + ph * .9);
      const dx = gx - px, dy = gy - py, near = Math.exp(-(dx * dx + dy * dy) / 22000);
      let r = on ? 2.7 + 1.9 * wave : .55 + .55 * wave;
      r += near * (on ? 2.4 : 2.1);
      if (bt < 3) { const dd = Math.hypot(gx - b.x, gy - b.y) - bt * 900; r += 3.4 * Math.exp(-dd * dd / 5000) * Math.max(0, 1 - bt / 3); }
      const m = Math.min(1, Math.hypot(Math.max(Math.abs(gx - cx) - 230, 0), Math.max(Math.abs(gy - cy) - 215, 0)) / 80);   // quiet behind the text
      r *= .18 + .82 * m; if (r < .25) continue;
      r = Math.min(r, STEP * .48); x.moveTo(gx + r, gy); x.arc(gx, gy, r, 0, 6.2832);
    }
    x.fillStyle = pass ? accentHex : (dark ? 'rgba(255,255,255,.2)' : 'rgba(10,10,20,.2)'); x.fill();
  }
  if (!still) requestAnimationFrame(frame);
}
requestAnimationFrame(frame);
"""

# 3. Orb: a glass sphere of the accent colours that takes the hovered provider's colours and opens on click.
ORB_CSS = r"""
body { background: radial-gradient(700px 420px at 50% 34%, color-mix(in srgb, var(--accent) 16%, transparent), transparent 70%),
  radial-gradient(circle at 1px 1px, color-mix(in srgb, var(--fg) 11%, transparent) 1px, transparent 0) 0 0 / 24px 24px, var(--bg); }
.orb { position: relative; width: 190px; height: 190px; margin: -30px auto -8px; transition: transform 1s cubic-bezier(.7, 0, .2, 1), opacity .5s .5s; }
.orb canvas { width: 100%; height: 100%; display: block; }
.open .orb { transform: scale(13); opacity: 0; }
.open main > :not(.orb) { opacity: 0; transition: opacity .35s; }
main > :not(.orb) { transition: opacity .5s .2s; }
.status { position: fixed; left: 0; right: 0; bottom: 14vh; }
.open .status, .going .status { opacity: 1 !important; color: var(--fg); font-size: 15px; z-index: 5; }
"""
ORB_JS = r"""
const c = document.getElementById('orb');
const g = gl2(c, `#version 300 es
precision highp float;
uniform vec2 R; uniform float T, D; uniform vec2 M; uniform vec3 C1, C2, C3; out vec4 o;` + NOISE + `
mat2 rot(float a){float s=sin(a),c=cos(a);return mat2(c,-s,s,c);}
void main(){
  vec2 p=(gl_FragCoord.xy/R)*2.-1.; vec2 s=p/.72; float rr=dot(s,s); float r=sqrt(rr);
  vec3 col=vec3(0.); float a=0.;
  if(rr<1.){
    float z=sqrt(1.-rr); vec3 N=vec3(s,z); vec3 n=N;
    n.xz=rot(T*.22+(M.x-.5)*1.6)*n.xz; n.yz=rot(.35-(M.y-.5)*1.1)*n.yz;
    float f1=fbm(n.xy*1.7+n.z*1.3+T*.09), f2=fbm(n.yz*2.2-n.x*1.1-T*.07+7.), f3=fbm(n.zx*3.1+T*.05+3.);
    col=mix(C1,C2,smoothstep(.3,.7,f1)); col=mix(col,C3,smoothstep(.42,.8,f2)*.85);
    col+=.25*smoothstep(.55,.9,f3);
    vec3 L=normalize(vec3(-.55,.65,.6));
    float d=.3+.75*clamp(dot(N,L),0.,1.);
    float sp=pow(clamp(dot(reflect(-L,N),vec3(0,0,1)),0.,1.),48.);
    float fres=pow(1.-z,2.2);
    col=col*d+fres*mix(C2,vec3(1.),.55)*.85+sp*.9;
    a=smoothstep(1.,.975,r);
  }
  float glow=exp(-max(r-1.,0.)*5.5)*.42*(1.-a)*smoothstep(1.36,1.05,r);
  vec3 gc=mix(C1,C2,.5);
  o=vec4(col*a+gc*glow,a+glow*mix(.9,.75,D));
}`, Math.min(devicePixelRatio, 2));
const hsl = ([r, gg, b]) => { const mx = Math.max(r, gg, b), mn = Math.min(r, gg, b), l = (mx + mn) / 2, d = mx - mn;
  let h = 0, s = 0; if (d) { s = d / (1 - Math.abs(2 * l - 1)); h = mx === r ? ((gg - b) / d) % 6 : mx === gg ? (b - r) / d + 2 : (r - gg) / d + 4; h /= 6; if (h < 0) h += 1; }
  return [h, s, l]; };
const unhsl = (h, s, l) => { const f = n => { const k = (n + h * 12) % 12, a = s * Math.min(l, 1 - l); return l - a * Math.max(-1, Math.min(k - 3, 9 - k, 1)); }; return [f(0), f(8), f(4)]; };
const [ah, as] = hsl(accent);
const base = [unhsl(ah, Math.max(as, .7), .55), unhsl((ah + .1) % 1, Math.max(as, .75), .7), unhsl((ah + .86) % 1, Math.max(as, .7), .32)];
const pal = { Google: [rgb('#4285f4'), rgb('#fbbc05'), rgb('#ea4335')], GitHub: [rgb('#e6edf3'), rgb('#8b949e'), rgb('#6e40c9')] };
const cur = base.map(v => [...v]);
if (g) {
  let time = seed, last = performance.now(), sp = 1, mx = .5, my = .5;
  const frame = now => {
    const dt = Math.min(.05, (now - last) / 1000); last = now; sp += ((1 + S.boost * 7) - sp) * .06; time += dt * sp;
    mx += (S.mx - mx) * .06; my += (S.my - my) * .06;
    const target = pal[S.hover] || base;
    for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) cur[i][j] += (target[i][j] - cur[i][j]) * .07;
    g.fit(); const gl = g.gl; gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT);
    gl.uniform2f(g.u('R'), c.width, c.height); gl.uniform1f(g.u('T'), time); gl.uniform2f(g.u('M'), mx, my);
    gl.uniform1f(g.u('D'), darkMq.matches ? 1 : 0);
    gl.uniform3fv(g.u('C1'), cur[0]); gl.uniform3fv(g.u('C2'), cur[1]); gl.uniform3fv(g.u('C3'), cur[2]);
    g.draw(); if (!still) requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}
window.onGo = () => setTimeout(() => document.body.classList.add('open'), 500);
window.onBack = () => document.body.classList.remove('open');
"""

pages = {
    "silk": (
        "Silk",
        "Slow folds of cloth in the accent colour, drawn by a shader and lit from wherever the pointer is. "
        "The folds differ for every site name. Choosing a provider makes the cloth run fast.",
        "",
        '<canvas id="bg"></canvas><div class="grain"></div>',
        MARK,
        SILK_JS,
    ),
    "halftone": (
        "Halftone",
        "The site's own name as a field of dots behind the form. Waves run through it, dots swell under the pointer, "
        "and choosing a provider sends a ripple out from the button.",
        "",
        '<canvas id="bg"></canvas>',
        MARK,
        HALF_JS,
    ),
    "orb": (
        "Orb",
        "A glass sphere in the accent colours stands for the site. It turns to follow the pointer, takes on the colours "
        "of the provider you point at, and opens to fill the screen when you choose one.",
        ORB_CSS,
        "",
        '<div class="orb"><canvas id="orb"></canvas></div>',
        ORB_JS,
    ),
}

for name, (_, _, css, bg, mark, js) in pages.items():
    body = BODY.replace("%%BG%%", bg).replace("%%MARK%%", mark).replace("%%G%%", G).replace("%%GH%%", GH)
    (out / f"{name}.html").write_text(
        '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>Sign in</title>\n'
        f"<style>{CSS}{css}</style>\n</head>{body}<script>{JS}{js}</script>\n</body>\n</html>\n"
    )

sections = "\n".join(
    f'<section><h2>{t}</h2><p>{d}</p><iframe data-src="{n}.html" title="{t}"></iframe>'
    f'<a data-href="{n}.html" target="_blank">Open on its own</a></section>'
    for n, (t, d, *_) in pages.items()
)
(out / "index.html").write_text(
    """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>nauth sign-in concepts</title>
<style>
body { margin: 0; padding: 28px 32px 60px; font-family: system-ui, sans-serif; background: #111114; color: #eee; }
h1 { margin: 0 0 6px; font-size: 22px; } .lead { margin: 0 0 18px; color: #9a9aa6; max-width: 70ch; line-height: 1.5; }
.bar { position: sticky; top: 0; z-index: 9; display: flex; flex-wrap: wrap; gap: 14px; align-items: center; padding: 12px 0;
  margin-bottom: 18px; background: #111114; border-bottom: 1px solid #26262c; font-size: 14px; }
.bar input[type=text] { background: #1b1b20; border: 1px solid #2c2c33; color: #eee; padding: 7px 10px; border-radius: 8px; width: 150px; }
.bar button { background: #1b1b20; border: 1px solid #2c2c33; color: #eee; padding: 7px 12px; border-radius: 8px; cursor: pointer; }
.bar button.on { border-color: #888; }
.sw { width: 22px; height: 22px; border-radius: 50%; border: 2px solid #111114; outline: 1px solid #444; cursor: pointer; padding: 0; }
section { margin-bottom: 44px; } h2 { margin: 0 0 4px; font-size: 18px; } section p { margin: 0 0 12px; color: #9a9aa6; max-width: 80ch; line-height: 1.5; }
iframe { display: block; width: 100%; height: 680px; border: 0; border-radius: 14px; background: #000; margin-bottom: 8px; }
a { color: #9db4ff; font-size: 14px; }
</style></head><body>
<h1>nauth sign-in concepts</h1>
<p class="lead">Three animated concepts. Move the pointer over each, hover the buttons, click one, or press G or H.
Change the site name and accent colour to see how each site gets its own look.</p>
<div class="bar">
  <label>Site name <input type="text" id="name" value="Example"></label>
  <span>Accent</span>
  <span id="sws"></span>
  <button id="dark" class="on">Dark</button><button id="light">Light</button>
</div>
"""
    + sections
    + """
<script>
const accents = ['#6d5efc', '#e5484d', '#12a594', '#f76b15', '#e93d82', '#3e63dd'];
let accent = accents[0], scheme = 'dark';
const sws = document.getElementById('sws');
for (const a of accents) { const b = document.createElement('button'); b.className = 'sw'; b.style.background = a;
  b.style.marginRight = '6px'; b.title = a; b.onclick = () => { accent = a; load(); }; sws.append(b); }
const name = document.getElementById('name');
function load() {
  const q = '?name=' + encodeURIComponent(name.value || 'Example') + '&accent=' + encodeURIComponent(accent)
    + '&host=' + encodeURIComponent((name.value || 'example').toLowerCase().replace(/[^a-z0-9]+/g, '') + '.com');
  for (const f of document.querySelectorAll('iframe')) { f.style.colorScheme = scheme; f.src = f.dataset.src + q; }
  for (const a of document.querySelectorAll('a[data-href]')) a.href = a.dataset.href + q;
  document.getElementById('dark').classList.toggle('on', scheme === 'dark');
  document.getElementById('light').classList.toggle('on', scheme === 'light');
}
let t; name.oninput = () => { clearTimeout(t); t = setTimeout(load, 400); };
document.getElementById('dark').onclick = () => { scheme = 'dark'; load(); };
document.getElementById('light').onclick = () => { scheme = 'light'; load(); };
load();
</script></body></html>
"""
)
print("wrote", len(pages), "concepts")
