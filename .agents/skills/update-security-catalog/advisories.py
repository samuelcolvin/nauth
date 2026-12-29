#!/usr/bin/env python3
"""Download the vulnerability databases, and list the findings that `security-catalog/` does not have.

Usage: advisories.py fetch [--year 2026]
       advisories.py ghsa --since 2026-12-01 [--until 2026-12-31] [--cwe 287 --cwe 863]
       advisories.py find REGEX [--since DATE] [--cwe 287] [--source nvd] [--all] [--count]

`fetch` downloads whole files, which have no rate limit: every CVE of a year from NVD, CISA's known exploited
vulnerabilities, and the OSV records for Rust, Go, npm and PyPI. A file less than 12 hours old is kept.
`ghsa` asks the GitHub advisory database through `gh`, month by month and one request at a time, and adds to a
local file. Run one copy at a time: GitHub refuses parallel requests for minutes.
`find` searches what the two commands stored, offline. It matches the regex against the id, the products and the
text, ignoring case, and prints one JSON object for each finding whose ids the catalog does not have. One with
`links_to_known` links to an advisory that the catalog has, and may be the same finding.

The files are kept in `~/.cache/nauth-advisories`, or in `$ADVISORIES_CACHE`. Only the standard library is used.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
ADVISORY_PAGE = re.compile(r'/(?:advisories|vulnerability)/(GHSA(?:-[0-9a-z]{4}){3})', re.IGNORECASE)
CACHE = Path(os.environ.get('ADVISORIES_CACHE') or Path.home() / '.cache/nauth-advisories')
ECOSYSTEMS = ['crates.io', 'Go', 'npm', 'PyPI']
MAX_AGE = 12 * 3600
KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'


def download(url: str, name: str) -> str:
    """Downloads a file into the cache unless a recent copy is there. Returns a line that says what happened."""
    path = CACHE / name
    if path.exists() and time.time() - path.stat().st_mtime < MAX_AGE:
        return f'{name}: kept'
    partial = path.with_suffix('.partial')
    try:
        with urllib.request.urlopen(url, timeout=120) as response, partial.open('wb') as f:
            shutil.copyfileobj(response, f)
    except OSError as e:
        return f'{name}: FAILED, {e}'
    partial.rename(path)
    return f'{name}: {path.stat().st_size / 1e6:.1f} MB'


def fetch(year: int) -> bool:
    """Downloads every bulk file at the same time. Returns whether all of them succeeded."""
    files = {
        f'nvd-{year}.json.gz': f'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz',
        'kev.json': KEV,
        **{f'osv-{e}.zip': f'https://osv-vulnerabilities.storage.googleapis.com/{e}/all.zip' for e in ECOSYSTEMS},
    }
    with ThreadPoolExecutor(len(files)) as pool:
        lines = list(pool.map(lambda item: download(item[1], item[0]), files.items()))
    print('\n'.join(lines), file=sys.stderr)
    return not any('FAILED' in line for line in lines)


def months(since: date, until: date) -> list[tuple[date, date]]:
    """The range split at the start of each month: one query for a whole year has returned too few advisories."""
    out = []
    while since <= until:
        following = (since.replace(day=1) + timedelta(days=32)).replace(day=1)
        out.append((since, min(until, following - timedelta(days=1))))
        since = following
    return out


def ask_github(path: str) -> list[dict]:
    """All pages of one query. Waits and tries again when GitHub's secondary rate limit refuses it."""
    for wait in (60, 120, 240, 0):
        done = subprocess.run(['gh', 'api', '--paginate', '--slurp', path], check=False, capture_output=True, text=True)
        if done.returncode == 0:
            return [a for page in json.loads(done.stdout) for a in page]
        if 'rate limit' not in (done.stdout + done.stderr).lower() or not wait:
            break
        print(f'GitHub refused the request, waiting {wait} s', file=sys.stderr)
        time.sleep(wait)
    raise SystemExit(f'gh api {path}: {done.stderr.strip()}')


def ghsa(since: date, until: date, cwes: list[str]) -> None:
    """Stores the advisories published in the range, reviewed and unreviewed, one line of JSON each."""
    path = CACHE / 'ghsa.jsonl'
    stored = {json.loads(line)['ghsa_id'] for line in path.open()} if path.exists() else set()
    with path.open('a') as f:
        for start, end in months(since, until):
            for kind in ('reviewed', 'unreviewed'):
                query = f'/advisories?type={kind}&published={start}..{end}&per_page=100'
                found = ask_github(query + (f'&cwes={",".join(cwes)}' if cwes else ''))
                new = [a for a in found if a['ghsa_id'] not in stored]
                stored |= {a['ghsa_id'] for a in new}
                f.writelines(json.dumps(a) + '\n' for a in new)
                f.flush()
                print(f'{start}..{end} {kind}: {len(found)}, {len(new)} new', file=sys.stderr)


def from_nvd() -> Iterator[dict]:
    """The records of each NVD year file."""
    for path in sorted(CACHE.glob('nvd-*.json.gz')):
        for item in json.loads(gzip.decompress(path.read_bytes()))['vulnerabilities']:
            c = item['cve']
            if c.get('vulnStatus') == 'Rejected':
                continue
            metrics = [m['cvssData'] for group in c.get('metrics', {}).values() for m in group if 'cvssData' in m]
            yield {
                'ids': [c['id']],
                'published': c['published'][:10],
                'cwes': sorted({d['value'] for w in c.get('weaknesses', []) for d in w['description']}),
                'cvss': max((m['baseScore'] for m in metrics), default=None),
                'products': [],
                'text': next((d['value'] for d in c['descriptions'] if d['lang'] == 'en'), ''),
                'references': sorted({r['url'] for r in c.get('references', [])}),
            }


def from_ghsa() -> Iterator[dict]:
    """The advisories that `ghsa` stored."""
    path = CACHE / 'ghsa.jsonl'
    for line in path.open() if path.exists() else ():
        a = json.loads(line)
        yield {
            'ids': [i for i in (a['cve_id'], a['ghsa_id']) if i],
            'published': a['published_at'][:10],
            'cwes': [c['cwe_id'] for c in a.get('cwes') or []],
            'cvss': (a.get('cvss') or {}).get('score'),
            'products': sorted({v['package']['name'] for v in a.get('vulnerabilities') or [] if v.get('package')}),
            'text': f'{a["summary"]}\n{a.get("description") or ""}',
            'references': [a['html_url'], *(a.get('references') or [])],
        }


def from_osv() -> Iterator[dict]:
    """The records of each OSV ecosystem file, without the malicious packages (`MAL-`)."""
    for path in sorted(CACHE.glob('osv-*.zip')):
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                if name.startswith('MAL-'):
                    continue
                o = json.loads(z.read(name))
                if 'withdrawn' not in o:
                    yield {
                        'ids': [*o.get('aliases', []), o['id']],
                        'published': o.get('published', o['modified'])[:10],
                        'cwes': (o.get('database_specific') or {}).get('cwe_ids') or [],
                        'cvss': None,
                        'products': sorted({a['package']['name'] for a in o.get('affected', []) if 'package' in a}),
                        'text': f'{o.get("summary", "")}\n{o.get("details", "")}',
                        'references': [r['url'] for r in o.get('references', [])],
                    }


def from_kev() -> Iterator[dict]:
    """CISA's known exploited vulnerabilities. `published` is the day CISA added the entry."""
    path = CACHE / 'kev.json'
    for v in json.loads(path.read_text())['vulnerabilities'] if path.exists() else ():
        yield {
            'ids': [v['cveID']],
            'published': v['dateAdded'],
            'cwes': v.get('cwes', []),
            'cvss': None,
            'products': [f'{v["vendorProject"]} {v["product"]}'],
            'text': f'{v["vulnerabilityName"]}\n{v["shortDescription"]}',
            'references': [f'https://nvd.nist.gov/vuln/detail/{v["cveID"]}'],
        }


SOURCES = {'ghsa': from_ghsa, 'osv': from_osv, 'nvd': from_nvd, 'kev': from_kev}


def find(
    regex: str, since: str, cwes: set[str], sources: list[str], known: set[str], every: bool = False
) -> Iterator[dict]:
    """The stored findings that match, each once, without those whose ids are in `known` unless `every` is true.

    # Arguments
    regex: searched for in the ids, products and text, ignoring case
    since: a date as YYYY-MM-DD; earlier findings are left out
    cwes: such as `{'CWE-287'}`; empty for any weakness
    known: ids in lower case

    A finding that links to the page of a known advisory has the ids of those in `links_to_known`: a CVE that was
    given to the advisory later, or another fault.
    """
    pattern = re.compile(regex, re.IGNORECASE)
    seen = set() if every else set(known)
    for source in sources:
        for r in SOURCES[source]():
            ids = {i.lower() for i in r['ids']}
            if r['published'] < since or ids & seen or (cwes and not cwes & set(r['cwes'])):
                continue
            if pattern.search(' '.join([*r['ids'], *r['products'], r['text']])):
                seen |= ids
                linked = {i.lower() for url in r['references'] for i in ADVISORY_PAGE.findall(url)} & known
                yield {'source': source, **r, **({'links_to_known': sorted(linked)} if linked else {})}


def main() -> int:
    """Runs one subcommand and returns the exit status."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    p = commands.add_parser('fetch')
    p.add_argument('--year', type=int, default=date.today().year)
    p = commands.add_parser('ghsa')
    p.add_argument('--since', type=date.fromisoformat, required=True)
    p.add_argument('--until', type=date.fromisoformat, default=date.today())
    p.add_argument('--cwe', action='append', default=[], help='a number; repeat for several')
    p = commands.add_parser('find')
    p.add_argument('regex')
    p.add_argument('--since', default='')
    p.add_argument('--cwe', action='append', default=[], help='a number; repeat for several')
    p.add_argument('--source', action='append', choices=list(SOURCES), help='every source by default')
    p.add_argument('--all', action='store_true', help='include findings that are in the catalog')
    p.add_argument('--count', action='store_true', help='print only the number of findings from each source')
    args = parser.parse_args()
    CACHE.mkdir(parents=True, exist_ok=True)

    if args.command == 'fetch':
        return int(not fetch(args.year))
    if args.command == 'ghsa':
        ghsa(args.since, args.until, args.cwe)
        return 0
    sys.path.insert(0, str(ROOT / 'security-catalog/scripts'))
    import main as catalog

    known = catalog.known_ids(catalog.load(catalog.CATALOG))
    counts = dict.fromkeys(args.source or SOURCES, 0)
    for r in find(
        args.regex, args.since, {f'CWE-{c}' for c in args.cwe}, args.source or list(SOURCES), known, args.all
    ):
        counts[r['source']] += 1
        if not args.count:
            print(json.dumps(r, ensure_ascii=False))
    print(counts, file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
