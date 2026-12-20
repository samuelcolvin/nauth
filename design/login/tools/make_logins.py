"""Writes six login page mockups and a gallery into design/login/."""

import pathlib
import sys

out = pathlib.Path(sys.argv[1])
icons = dict(line.split("=", 1) for line in pathlib.Path(__file__).with_name("icons.txt").read_text().splitlines() if line)
G, GH = icons["GOOGLE"].strip(), icons["GITHUB"].strip()

HEAD = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in - Example</title>
<style>
{css}
</style>
</head>
"""

LOGO_MARK = (
    '<svg viewBox="0 0 32 32" width="{s}" height="{s}" aria-hidden="true">'
    '<rect width="32" height="32" rx="8" fill="var(--accent)"/>'
    '<path d="M9 23V9h3.2l7.4 9.4V9H23v14h-3.1l-7.5-9.5V23z" fill="#fff"/></svg>'
)

SHIELD = (
    '<svg viewBox="0 0 16 16" width="12" height="12" aria-hidden="true" fill="none" stroke="currentColor" '
    'stroke-width="1.5"><path d="M8 1.5 3 3.5v4c0 3.2 2.1 5.6 5 7 2.9-1.4 5-3.8 5-7v-4z"/></svg>'
)

pages = {}

# 1. Access: closest to the reference. Product mark above a quiet card, host line, labelled provider rows.
pages["1-access"] = (
    "Access",
    "Closest to the Cloudflare page: site mark above a quiet card, the host, a clear heading, provider rows with icons.",
    """
:root { color-scheme: light dark; --accent: #4f46e5; --bg: #fafafa; --card: #fff; --text: #111;
  --muted: #6b6b6b; --line: #e6e6e6; --hover: #f4f4f5;
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
@media (prefers-color-scheme: dark) { :root { --bg: #000; --card: #0f0f0f; --text: #f2f2f2; --muted: #9a9a9a;
  --line: #262626; --hover: #181818; } }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: var(--bg); color: var(--text);
  padding: 24px; }
.wrap { width: 100%; max-width: 460px; display: flex; flex-direction: column; align-items: center; gap: 24px; }
.brand { display: flex; align-items: center; gap: 10px; font-size: 26px; font-weight: 650; letter-spacing: -.02em; }
.card { width: 100%; background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 32px; }
.host { margin: 0 0 16px; color: var(--muted); font-size: 14px; }
h1 { margin: 0 0 20px; font-size: 20px; font-weight: 550; letter-spacing: -.01em; }
.label { margin: 0 0 8px; font-size: 13px; }
ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 8px; }
a.idp { display: flex; align-items: center; gap: 12px; padding: 10px 14px; border: 1px solid var(--line);
  border-radius: 8px; color: inherit; text-decoration: none; font-size: 14px; }
a.idp:hover { background: var(--hover); }
a.idp:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.dot { color: var(--muted); }
footer { color: var(--muted); font-size: 12px; display: flex; align-items: center; gap: 6px; }
footer a { color: inherit; }
""",
    f"""
<body>
<div class="wrap">
  <div class="brand">{LOGO_MARK.format(s=34)} Example</div>
  <main class="card">
    <p class="host">app.example.com</p>
    <h1>Sign in to Example</h1>
    <p class="label">Sign in with:</p>
    <ul>
      <li><a class="idp" href="#">{G} Google <span class="dot">·</span> <span class="dot">your work account</span></a></li>
      <li><a class="idp" href="#">{GH} GitHub</a></li>
    </ul>
  </main>
  <footer>{SHIELD}<span>Secured by <a href="#">nauth</a></span></footer>
</div>
</body>
</html>
""",
)

# 2. Split: brand panel on the left in the accent colour, the form on the right. Collapses on mobile.
pages["2-split"] = (
    "Split",
    "A brand panel in the site's accent colour beside the form. Room for a logo and one line about the site.",
    """
:root { color-scheme: light dark; --accent: #4f46e5; --bg: #fff; --text: #0f172a; --muted: #64748b;
  --line: #e2e8f0; --hover: #f8fafc;
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
@media (prefers-color-scheme: dark) { :root { --bg: #0b0d12; --text: #e5e7eb; --muted: #94a3b8; --line: #1f2430;
  --hover: #121620; } }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  background: var(--bg); color: var(--text); }
.panel { position: relative; overflow: hidden; padding: 48px; display: flex; flex-direction: column;
  justify-content: space-between; color: #fff;
  background: radial-gradient(120% 80% at 0% 100%, color-mix(in srgb, var(--accent) 60%, #000) 0%, transparent 60%),
    linear-gradient(160deg, var(--accent), color-mix(in srgb, var(--accent) 55%, #000)); }
.panel::after { content: ""; position: absolute; inset: 0; opacity: .12;
  background-image: linear-gradient(#fff 1px, transparent 1px), linear-gradient(90deg, #fff 1px, transparent 1px);
  background-size: 40px 40px; mask-image: linear-gradient(to top right, #000, transparent 70%); }
.brand { display: flex; align-items: center; gap: 12px; font-weight: 650; font-size: 18px; position: relative; z-index: 1; }
.brand svg rect { fill: #fff; } .brand svg path { fill: var(--accent); }
.pitch { position: relative; z-index: 1; max-width: 26rem; }
.pitch h2 { font-size: 32px; line-height: 1.15; letter-spacing: -.02em; margin: 0 0 12px; font-weight: 650; }
.pitch p { margin: 0; opacity: .85; line-height: 1.5; }
.form { display: grid; place-items: center; padding: 48px 24px; }
.inner { width: 100%; max-width: 360px; }
h1 { font-size: 24px; letter-spacing: -.02em; margin: 0 0 6px; font-weight: 650; }
.sub { margin: 0 0 28px; color: var(--muted); }
ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; }
a.idp { display: flex; align-items: center; justify-content: center; gap: 10px; height: 44px; border: 1px solid var(--line);
  border-radius: 10px; color: inherit; text-decoration: none; font-weight: 550; font-size: 15px; }
a.idp:hover { background: var(--hover); }
a.idp:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.fine { margin: 28px 0 0; color: var(--muted); font-size: 12.5px; line-height: 1.5; }
.fine a { color: inherit; }
@media (max-width: 760px) { body { grid-template-columns: 1fr; grid-template-rows: auto 1fr; } .panel { padding: 24px; min-height: 0; }
  .pitch { display: none; } }
""",
    f"""
<body>
<aside class="panel">
  <div class="brand">{LOGO_MARK.format(s=32)} Example</div>
  <div class="pitch">
    <h2>Welcome back.</h2>
    <p>Example is private. Sign in with an account your organisation has approved.</p>
  </div>
</aside>
<main class="form">
  <div class="inner">
    <h1>Sign in</h1>
    <p class="sub">to continue to app.example.com</p>
    <ul>
      <li><a class="idp" href="#">{G} Continue with Google</a></li>
      <li><a class="idp" href="#">{GH} Continue with GitHub</a></li>
    </ul>
    <p class="fine">Example receives your name and email address. Secured by <a href="#">nauth</a>.</p>
  </div>
</main>
</body>
</html>
""",
)

# 3. Spotlight: no card, a large mark, pill buttons, faint dot grid and a glow of the accent colour.
pages["3-spotlight"] = (
    "Spotlight",
    "No card. A large mark on a faint dot grid with a glow of the accent colour, and pill-shaped buttons.",
    """
:root { color-scheme: light dark; --accent: #4f46e5; --bg: #fbfbfd; --text: #0b0b0f; --muted: #6e6e78;
  --btn: #fff; --line: #e4e4ea;
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
@media (prefers-color-scheme: dark) { :root { --bg: #08080b; --text: #f4f4f6; --muted: #8d8d99; --btn: #141419;
  --line: #24242c; } }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; color: var(--text);
  background:
    radial-gradient(600px 360px at 50% 30%, color-mix(in srgb, var(--accent) 22%, transparent), transparent 70%),
    radial-gradient(circle at 1px 1px, color-mix(in srgb, var(--text) 12%, transparent) 1px, transparent 0) 0 0 / 22px 22px,
    var(--bg); }
main { width: 100%; max-width: 380px; text-align: center; }
.mark { display: inline-grid; place-items: center; width: 72px; height: 72px; border-radius: 20px; margin-bottom: 24px;
  box-shadow: 0 10px 40px -10px var(--accent), 0 0 0 1px color-mix(in srgb, var(--accent) 40%, transparent); }
h1 { margin: 0 0 8px; font-size: 28px; letter-spacing: -.03em; font-weight: 700; }
.sub { margin: 0 0 32px; color: var(--muted); }
.sub b { color: var(--text); font-weight: 600; }
ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 12px; }
a.idp { display: flex; align-items: center; justify-content: center; gap: 10px; height: 48px; border-radius: 999px;
  background: var(--btn); border: 1px solid var(--line); color: inherit; text-decoration: none; font-weight: 600;
  box-shadow: 0 1px 2px rgb(0 0 0 / 5%); transition: transform .12s, box-shadow .12s; }
a.idp:hover { transform: translateY(-1px); box-shadow: 0 6px 18px -8px rgb(0 0 0 / 25%); }
a.idp:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
footer { margin-top: 40px; color: var(--muted); font-size: 12px; }
footer a { color: inherit; }
""",
    f"""
<body>
<main>
  <div class="mark">{LOGO_MARK.format(s=72)}</div>
  <h1>Sign in to Example</h1>
  <p class="sub">Continue to <b>app.example.com</b></p>
  <ul>
    <li><a class="idp" href="#">{G} Continue with Google</a></li>
    <li><a class="idp" href="#">{GH} Continue with GitHub</a></li>
  </ul>
  <footer>Secured by <a href="#">nauth</a></footer>
</main>
</body>
</html>
""",
)

# 4. Terminal: for developer tools. Monospace, a window frame, the request shown as a command.
pages["4-terminal"] = (
    "Terminal",
    "For developer tools: monospace, a window frame, and the request written out as a command.",
    """
:root { color-scheme: dark; --accent: #3ddc97; --bg: #0a0c0b; --panel: #101413; --text: #d7e0dc; --muted: #6f7d77;
  --line: #1f2724; --warn: #f5c451;
  font-family: ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace; }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; background: var(--bg);
  color: var(--text); font-size: 14px; }
.win { width: 100%; max-width: 560px; background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
  box-shadow: 0 30px 80px -30px rgb(0 0 0 / 80%); overflow: hidden; }
.bar { display: flex; align-items: center; gap: 8px; padding: 10px 14px; border-bottom: 1px solid var(--line);
  color: var(--muted); font-size: 12px; }
.bar i { width: 11px; height: 11px; border-radius: 50%; background: #2a3330; }
.bar span { margin-left: auto; }
.body { padding: 22px 24px 26px; line-height: 1.7; }
.p { color: var(--accent); }
.c { color: var(--muted); }
.w { color: var(--warn); }
h1 { font-size: 14px; font-weight: 400; margin: 0; }
ul { list-style: none; margin: 14px 0 6px; padding: 0; display: grid; gap: 8px; }
a.idp { display: flex; align-items: center; gap: 12px; padding: 10px 14px; border: 1px solid var(--line);
  border-radius: 6px; color: var(--text); text-decoration: none; background: #0c100f; }
a.idp:hover, a.idp:focus-visible { border-color: var(--accent); outline: none; color: #fff; }
a.idp kbd { margin-left: auto; color: var(--muted); font: inherit; font-size: 12px; }
a.idp svg { color: #fff; }
.cursor { display: inline-block; width: 8px; height: 16px; background: var(--accent); vertical-align: -3px;
  animation: b 1.1s steps(1) infinite; }
@keyframes b { 50% { opacity: 0; } }
""",
    f"""
<body>
<main class="win">
  <div class="bar"><i></i><i></i><i></i><span>app.example.com</span></div>
  <div class="body">
    <h1><span class="p">$</span> nauth login <span class="c">--site</span> example</h1>
    <div class="c"># a session is required to continue to /dashboard</div>
    <div class="w">? choose an identity provider</div>
    <ul>
      <li><a class="idp" href="#">{G} google <kbd>↵</kbd></a></li>
      <li><a class="idp" href="#">{GH} github <kbd>↵</kbd></a></li>
    </ul>
    <div><span class="p">$</span> <span class="cursor"></span></div>
  </div>
</main>
</body>
</html>
""",
)

# 5. Aurora: a soft gradient mesh with a frosted card.
pages["5-aurora"] = (
    "Aurora",
    "A soft gradient mesh built from the accent colour, with a frosted card on top.",
    """
:root { color-scheme: light dark; --accent: #4f46e5; --accent2: #06b6d4; --accent3: #ec4899; --text: #0f1020;
  --muted: #5a5b70; --card: rgb(255 255 255 / 62%); --line: rgb(255 255 255 / 70%); --btn: rgb(255 255 255 / 85%);
  --bg: #eef0ff;
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
@media (prefers-color-scheme: dark) { :root { --text: #f1f1f8; --muted: #a8a9bf; --card: rgb(18 18 30 / 55%);
  --line: rgb(255 255 255 / 10%); --btn: rgb(255 255 255 / 6%); --bg: #07070f; } }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; color: var(--text);
  background:
    radial-gradient(40vw 40vw at 15% 20%, color-mix(in srgb, var(--accent) 55%, transparent), transparent 70%),
    radial-gradient(35vw 35vw at 85% 30%, color-mix(in srgb, var(--accent2) 45%, transparent), transparent 70%),
    radial-gradient(45vw 35vw at 60% 95%, color-mix(in srgb, var(--accent3) 40%, transparent), transparent 70%),
    var(--bg); }
.card { width: 100%; max-width: 400px; padding: 36px; border-radius: 20px; background: var(--card);
  border: 1px solid var(--line); backdrop-filter: blur(24px) saturate(140%);
  box-shadow: 0 30px 60px -30px rgb(20 20 60 / 45%); }
.top { display: flex; align-items: center; gap: 12px; margin-bottom: 28px; }
.top b { font-size: 16px; }
.top small { display: block; color: var(--muted); font-size: 12.5px; }
h1 { margin: 0 0 6px; font-size: 26px; letter-spacing: -.02em; font-weight: 650; }
.sub { margin: 0 0 24px; color: var(--muted); }
ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; }
a.idp { display: flex; align-items: center; justify-content: center; gap: 10px; height: 46px; border-radius: 12px;
  background: var(--btn); border: 1px solid var(--line); color: inherit; text-decoration: none; font-weight: 600; }
a.idp:hover { background: color-mix(in srgb, var(--btn) 70%, var(--accent) 12%); }
a.idp:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
footer { margin-top: 26px; text-align: center; color: var(--muted); font-size: 12px; }
footer a { color: inherit; }
""",
    f"""
<body>
<main class="card">
  <div class="top">{LOGO_MARK.format(s=40)}<div><b>Example</b><small>app.example.com</small></div></div>
  <h1>Welcome back</h1>
  <p class="sub">Sign in to continue.</p>
  <ul>
    <li><a class="idp" href="#">{G} Continue with Google</a></li>
    <li><a class="idp" href="#">{GH} Continue with GitHub</a></li>
  </ul>
  <footer>Secured by <a href="#">nauth</a></footer>
</main>
</body>
</html>
""",
)

# 6. Editorial: left-aligned, serif heading, says plainly what is shared and who can get in.
pages["6-editorial"] = (
    "Editorial",
    "Left-aligned, with a serif heading on warm paper, and a plain statement of what is shared and who can get in.",
    """
:root { color-scheme: light dark; --accent: #b4532a; --bg: #f5f1ea; --text: #1d1a16; --muted: #6d655a;
  --line: #ddd4c6; --btn: #fffdf9;
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
@media (prefers-color-scheme: dark) { :root { --bg: #16130f; --text: #efe8dc; --muted: #a39887; --line: #2e2820;
  --btn: #1d1914; --accent: #e08a5f; } }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 32px; background: var(--bg);
  color: var(--text); }
main { width: 100%; max-width: 440px; }
.eyebrow { display: flex; align-items: center; gap: 10px; margin-bottom: 40px; font-size: 13px; color: var(--muted);
  letter-spacing: .06em; text-transform: uppercase; }
.eyebrow::after { content: ""; flex: 1; height: 1px; background: var(--line); }
h1 { font-family: ui-serif, "Iowan Old Style", "Palatino Linotype", Palatino, Georgia, serif; font-weight: 500;
  font-size: 44px; line-height: 1.05; letter-spacing: -.02em; margin: 0 0 16px; }
h1 em { color: var(--accent); }
.sub { margin: 0 0 32px; color: var(--muted); font-size: 16px; line-height: 1.55; }
ul { list-style: none; margin: 0; padding: 0; border-top: 1px solid var(--line); }
li { border-bottom: 1px solid var(--line); }
a.idp { display: flex; align-items: center; gap: 14px; padding: 16px 4px; color: inherit; text-decoration: none;
  font-size: 16px; }
a.idp::after { content: "→"; margin-left: auto; color: var(--muted); transition: transform .15s; }
a.idp:hover::after { transform: translateX(4px); color: var(--accent); }
a.idp:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.fine { margin: 28px 0 0; font-size: 13px; color: var(--muted); line-height: 1.55; }
.fine a { color: inherit; }
""",
    f"""
<body>
<main>
  <div class="eyebrow">{LOGO_MARK.format(s=22)} Example</div>
  <h1>Sign in to <em>Example</em>.</h1>
  <p class="sub">This site is private. Use the account you were invited with.</p>
  <ul>
    <li><a class="idp" href="#">{G} Continue with Google</a></li>
    <li><a class="idp" href="#">{GH} Continue with GitHub</a></li>
  </ul>
  <p class="fine">Example will receive your name and email address. Secured by <a href="#">nauth</a>.</p>
</main>
</body>
</html>
""",
)

for name, (_, _, css, body) in pages.items():
    (out / f"{name}.html").write_text(HEAD.format(css=css.strip()) + body.lstrip())

cards = "\n".join(
    f"""<section><h2>{i}. {title}</h2><p>{desc}</p>
<div class="pair"><iframe class="light" src="{name}.html" title="{title}, light"></iframe>
<iframe class="dark" src="{name}.html" title="{title}, dark"></iframe></div>
<a href="{name}.html">Open on its own</a></section>"""
    for i, (name, (title, desc, _, _)) in enumerate(pages.items(), 1)
)
(out / "index.html").write_text(
    f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>nauth sign-in options</title>
<style>
body {{ margin: 0; padding: 32px; font-family: system-ui, sans-serif; background: #e9e9ee; color: #111; }}
h1 {{ margin: 0 0 4px; }} .lead {{ margin: 0 0 32px; color: #555; }}
section {{ margin-bottom: 48px; }} h2 {{ margin: 0 0 4px; font-size: 18px; }} section p {{ margin: 0 0 12px; color: #555; }}
.pair {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 8px; }}
iframe {{ width: 100%; height: 520px; border: 0; border-radius: 10px; background: #fff;
  box-shadow: 0 1px 3px rgb(0 0 0 / 15%); }}
iframe.light {{ color-scheme: light; }} iframe.dark {{ color-scheme: dark; }}
a {{ font-size: 14px; }}
</style></head><body>
<h1>nauth sign-in options</h1>
<p class="lead">Six designs for the sign-in page. Each pair shows the light and dark versions. All six use system fonts and
no scripts, and take the site name, an optional logo and the provider list, as the templates do today.</p>
{cards}
</body></html>
"""
)
print("wrote", len(pages), "pages")
