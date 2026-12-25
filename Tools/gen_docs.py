#!/usr/bin/env python3
"""Page de documentation (docs/index.html), générée depuis README.md.

Usage : python3 -I Tools/gen_docs.py [dossier du dépôt] [fichier de sortie]
Le dossier docs/ (documentation et interface graphique) s'héberge tel quel sur un serveur statique.
À relancer après toute modification du README ; les tests Linux vérifient que la page est à jour.
"""
import html
import os
import re
import sys

REPO = 'https://github.com/PasTeeke/hostsecframework/blob/main/'


def slug(text):
    """Ancre au format GitHub, pour que les liens du sommaire du README fonctionnent aussi ici."""
    return re.sub(r'[^\w\- ]', '', text.lower()).replace(' ', '-')


def link_target(url):
    if url.startswith(('#', 'http://', 'https://')):
        return url
    if url.startswith('docs/'):
        return url[len('docs/'):]  # même dossier une fois hébergé
    return REPO + url  # autre fichier du dépôt


def inline(text):
    out = []
    for i, part in enumerate(text.split('`')):
        if i % 2:
            out.append('<code>' + html.escape(part) + '</code>')
        else:
            part = html.escape(part, quote=False)
            part = re.sub(r'\[([^\]]+)\]\(([^)]+)\)',
                          lambda m: '<a href="%s">%s</a>' % (html.escape(link_target(m.group(2))), m.group(1)), part)
            out.append(part)
    return ''.join(out)


def convert(md):
    lines = md.split('\n')
    out, i, toc = [], 0, []
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
        elif line.startswith('```'):
            lang = line[3:].strip()
            j = i + 1
            while not lines[j].startswith('```'):
                j += 1
            code = html.escape('\n'.join(lines[i + 1:j]))
            out.append('<pre><code class="lang-%s">%s</code></pre>' % (lang or 'text', code))
            i = j + 1
        elif re.match(r'#{1,3} ', line):
            level = len(line.split(' ')[0])
            text = line[level + 1:].strip()
            if level == 2:
                toc.append((slug(text), text))
            out.append('<h%d id="%s">%s</h%d>' % (level, slug(text), inline(text), level))
            i += 1
        elif line.startswith('|'):
            rows = []
            while i < len(lines) and lines[i].startswith('|'):
                rows.append([c.strip() for c in lines[i].strip().strip('|').split('|')])
                i += 1
            head, body = rows[0], rows[2:]
            t = ['<div class="table"><table><thead><tr>' + ''.join('<th scope="col">%s</th>' % inline(c) for c in head) + '</tr></thead><tbody>']
            for r in body:
                t.append('<tr>' + ''.join('<td>%s</td>' % inline(c) for c in r) + '</tr>')
            out.append(''.join(t) + '</tbody></table></div>')
        elif re.match(r'(- |\d+\. )', line):
            ordered = line[0].isdigit()
            items = []
            while i < len(lines) and (re.match(r'(- |\d+\. )', lines[i]) or (lines[i].startswith('  ') and items)):
                if lines[i].startswith('  '):
                    items[-1] += ' ' + lines[i].strip()
                else:
                    items.append(re.sub(r'^(- |\d+\. )', '', lines[i]))
                i += 1
            tag = 'ol' if ordered else 'ul'
            out.append('<%s>%s</%s>' % (tag, ''.join('<li>%s</li>' % inline(x) for x in items), tag))
        else:
            para = []
            while i < len(lines) and lines[i].strip() and not re.match(r'(```|#{1,3} |\||- |\d+\. )', lines[i]):
                para.append(lines[i].strip())
                i += 1
            out.append('<p>%s</p>' % inline(' '.join(para)))
    return '\n'.join(out), toc


PAGE = '''<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HostSecFramework, documentation</title>
<!-- Généré par Tools/gen_docs.py à partir de README.md. Ne pas modifier à la main. -->
<style>
:root {
  --bg: #eef1f3; --surface: #ffffff; --ink: #17222b; --muted: #55636e; --line: #c9d1d7; --focus: #2f5da8;
  --t-essentiel: #e3c56b; --t-standard: #b9824a; --t-renforce: #7a4a8c; --t-eleve: #2f5da8; --t-maximal: #22384f;
  --font: "Segoe UI Variable Text", "Segoe UI", "SF Pro Text", -apple-system, Cantarell, "Noto Sans", Ubuntu, sans-serif;
  --font-display: "Segoe UI Variable Display", "Segoe UI", "SF Pro Display", -apple-system, Cantarell, "Noto Sans", sans-serif;
  --mono: ui-monospace, "Cascadia Mono", "SF Mono", Consolas, "DejaVu Sans Mono", monospace;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 16px/1.6 var(--font); }
:focus-visible { outline: 3px solid var(--focus); outline-offset: 2px; }
a { color: var(--focus); }
.temper { display: grid; grid-template-columns: repeat(5, 1fr); height: 8px; }
.temper span:nth-child(1) { background: var(--t-essentiel); } .temper span:nth-child(2) { background: var(--t-standard); }
.temper span:nth-child(3) { background: var(--t-renforce); } .temper span:nth-child(4) { background: var(--t-eleve); }
.temper span:nth-child(5) { background: var(--t-maximal); }
nav.top { background: var(--ink); color: #fff; }
nav.top .in { max-width: 1180px; margin: 0 auto; padding: 12px 24px; display: flex; flex-wrap: wrap; gap: 8px 24px; align-items: center; }
nav.top .brand { font: 650 1.0625rem var(--font-display); margin-right: auto; }
nav.top a { color: #fff; text-decoration: none; padding: 8px 2px; border-bottom: 2px solid transparent; }
nav.top a:hover, nav.top a[aria-current] { border-bottom-color: var(--t-essentiel); }
.layout { max-width: 1180px; margin: 0 auto; padding: 32px 24px 64px; display: grid; grid-template-columns: 240px minmax(0, 1fr); gap: 48px; align-items: start; }
.layout > * { min-width: 0; }
aside.toc { position: sticky; top: 16px; font-size: 0.9375rem; }
aside.toc h2 { font: 650 0.9375rem var(--font-display); margin: 0 0 8px; color: var(--muted); }
aside.toc ol { list-style: none; margin: 0; padding: 0; border-left: 2px solid var(--line); }
aside.toc li a { display: block; padding: 5px 0 5px 12px; color: var(--ink); text-decoration: none; margin-left: -2px; border-left: 2px solid transparent; }
aside.toc li a:hover { border-left-color: var(--ink); }
aside.toc .cta { display: block; margin-top: 20px; background: var(--t-essentiel); color: var(--ink); text-decoration: none; font-weight: 650; padding: 10px 12px; border-radius: 4px; text-align: center; }
article { max-width: 78ch; }
article h1 { font: 650 2.25rem/1.15 var(--font-display); margin: 0 0 16px; letter-spacing: -0.01em; }
article h2 { font: 650 1.5rem/1.25 var(--font-display); margin: 44px 0 12px; padding-top: 16px; border-top: 2px solid var(--ink); }
article h3 { font: 650 1.125rem/1.3 var(--font-display); margin: 28px 0 8px; }
article p, article li { max-width: 75ch; }
article code { font: 0.875em var(--mono); background: #e2e7eb; padding: 1px 4px; border-radius: 3px; }
article pre { background: var(--ink); color: #e3eaef; padding: 14px 16px; border-radius: 4px; overflow-x: auto; font: 14px/1.5 var(--mono); }
article pre code { background: none; padding: 0; color: inherit; font: inherit; }
.table { overflow-x: auto; margin: 16px 0; }
table { border-collapse: collapse; background: var(--surface); width: 100%; font-size: 0.9375rem; }
th, td { text-align: left; vertical-align: top; padding: 9px 12px; border-bottom: 1px solid var(--line); }
th { background: #dde3e7; font-weight: 650; }
article #sommaire, article #sommaire + ol { display: none; }
@media (max-width: 900px) {
  .layout { grid-template-columns: 1fr; gap: 16px; padding: 20px 16px 48px; }
  aside.toc { position: static; }
  article h1 { font-size: 1.75rem; }
}
</style>
</head>
<body>
<div class="temper" aria-hidden="true"><span></span><span></span><span></span><span></span><span></span></div>
<nav class="top" aria-label="Site"><div class="in">
  <span class="brand">HostSecFramework</span>
  <a href="index.html" aria-current="page">Documentation</a>
  <a href="composer.html">Composer un audit</a>
  <a href="https://github.com/PasTeeke/hostsecframework">Code source</a>
</div></nav>
<div class="layout">
  <aside class="toc" aria-labelledby="toc-h">
    <h2 id="toc-h">Sommaire</h2>
    <ol>
{{toc}}
    </ol>
    <a class="cta" href="composer.html">Composer un audit</a>
  </aside>
  <article>
{{body}}
  </article>
</div>
</body>
</html>
'''


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(root, 'docs', 'index.html')
    body, toc = convert(open(os.path.join(root, 'README.md'), encoding='utf-8').read())
    toc_html = '\n'.join('      <li><a href="#%s">%s</a></li>' % (s, inline(t)) for s, t in toc if s != 'sommaire')
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        f.write(PAGE.replace("{{toc}}", toc_html).replace("{{body}}", body))
    print(out)


if __name__ == '__main__':
    main()
