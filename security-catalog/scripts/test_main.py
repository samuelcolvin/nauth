"""Tests of `main.py` and of the skill's `advisories.py`, run with `make test-scripts`."""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import date
from pathlib import Path

import main as catalog
import pytest

SKILLS = catalog.ROOT / '.agents/skills'
spec = importlib.util.spec_from_file_location('advisories', SKILLS / 'update-security-catalog/advisories.py')
assert spec and spec.loader
advisories = importlib.util.module_from_spec(spec)
spec.loader.exec_module(advisories)

RECORD = {
    'id': 'CVE-2026-1, GHSA-aaaa-bbbb-cccc',
    'project': 'Some: Proxy',
    'published': '2026-01-02',
    'severity': 'high',
    'affected': '>= 1.0, < 2',
    'class': 'cache',
    'summary': 'A "private" page | was cached.',
    'title': 'Cached page',
    'what_happened': 'A shared cache stored the page.',
    'mechanism': 'GET /account',
    'references': ['https://example.com/1'],
}
NOTES = {'cache': {'relevance': 'high', 'note': 'See `auth::missing_function`.'}}


@pytest.fixture
def root(tmp_path: Path) -> Path:
    """An empty catalog with one group."""
    (tmp_path / 'group').mkdir()
    (tmp_path / 'README.md').write_text(f'# Catalog\n\n{catalog.BEGIN}\n')
    (tmp_path / 'group/README.md').write_text(f'# A group\n\n{catalog.BEGIN}\n')
    return tmp_path


def index(root: Path) -> None:
    for path, text in catalog.tables(root, catalog.load(root)).items():
        path.write_text(text)


def test_the_catalog_is_consistent():
    assert catalog.problems(catalog.CATALOG) == []


def test_add_index_and_check(root: Path):
    assert catalog.add(root, [RECORD], 'group', NOTES) == (1, 0)
    (finding,) = catalog.load(root)
    assert finding.path.name == 'some-proxy-cve-2026-1.md'
    assert finding.meta['affected'] == '>= 1.0, < 2'
    assert finding.meta['summary'] == RECORD['summary']
    assert 'Mechanism: GET /account' in finding.section('What happened')
    assert [p for p in catalog.problems(root) if 'out of date' in p]
    index(root)
    assert catalog.problems(root) == []
    listed = (root / 'group/README.md').read_text()
    assert '### High relevance (1)\n\n- **[CVE-2026-1, GHSA-aaaa-bbbb-cccc](some-proxy-cve-2026-1.md)**: ' in listed
    assert '\n  A "private" page | was cached.\n' in listed
    assert '| [A group](group/) | 1   | 1    | 0      | 0   |' in (root / 'README.md').read_text()


def test_escape():
    assert catalog.escape('a <b> __proto__ *') == r'a \<b> \_\_proto\_\_ \*'
    assert catalog.escape('`<b> *` is\nkept, one ` is not') == r'`<b> *` is kept, one \` is not'
    assert [catalog.escape(s) for s in ('- a', '# a', '1. a')] == [r'\- a', r'\# a', r'1\. a']


def test_add_skips_what_is_known_by_any_id(root: Path):
    catalog.add(root, [RECORD], 'group', NOTES)
    again = {**RECORD, 'id': 'GHSA-aaaa-bbbb-cccc', 'project': 'other'}
    assert catalog.add(root, [again], 'group', NOTES) == (0, 1)


def test_add_writes_nothing_when_a_record_has_no_note(root: Path):
    other = {**RECORD, 'id': 'CVE-2026-2', 'class': 'no note for this'}
    with pytest.raises(ValueError, match='CVE-2026-2: missing relevance, note'):
        catalog.add(root, [RECORD, other], 'group', NOTES)
    assert catalog.load(root) == []


def test_check_reports_a_malformed_finding(root: Path):
    catalog.add(root, [RECORD], 'group', NOTES)
    path = root / 'group/some-proxy-cve-2026-1.md'
    path.write_text(path.read_text().replace('relevance: high', 'relevance: huge'))
    assert any("relevance is 'huge'" in p for p in catalog.problems(root))


def test_search_ranks_the_closest_first(root: Path):
    other = {**RECORD, 'id': 'CVE-2026-2', 'title': 'Loop', 'summary': 'A loop.', 'what_happened': 'It never ends.'}
    catalog.add(root, [other, RECORD], 'group', NOTES)
    found = catalog.search(catalog.load(root), 'shared caches')
    assert [f.meta['id'] for f in found] == [RECORD['id'], 'CVE-2026-2']
    assert catalog.search(catalog.load(root), 'nothingmatches') == []


def test_stale_names(root: Path):
    catalog.add(root, [RECORD], 'group', NOTES)
    (stale,) = catalog.stale(catalog.load(root), catalog.ROOT)
    assert stale.startswith('auth::missing_function: 1, such as ')


def test_months():
    assert advisories.months(date(2026, 11, 20), date(2027, 1, 3)) == [
        (date(2026, 11, 20), date(2026, 11, 30)),
        (date(2026, 12, 1), date(2026, 12, 31)),
        (date(2027, 1, 1), date(2027, 1, 3)),
    ]


def test_find_leaves_out_known_ids_and_repeats(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(advisories, 'CACHE', tmp_path)
    kev = {'dateAdded': '2026-02-01', 'vendorProject': 'A', 'product': 'Proxy', 'vulnerabilityName': 'Path bypass'}
    entries = [{**kev, 'cveID': f'CVE-2026-{n}', 'shortDescription': '', 'cwes': ['CWE-22']} for n in (1, 2, 2)]
    (tmp_path / 'kev.json').write_text(json.dumps({'vulnerabilities': entries}))

    def ids(regex: str, since: str = '', cwes: set[str] = frozenset()) -> list[str]:  # type: ignore[assignment]
        return [i for r in advisories.find(regex, since, cwes, ['kev'], {'cve-2026-1'}) for i in r['ids']]

    assert ids('a proxy path') == ['CVE-2026-2']  # the product and the text
    assert ids('PATH bypass') == ['CVE-2026-2']
    assert ids('bypass', since='2026-03-01') == []
    assert ids('bypass', cwes={'CWE-287'}) == []


def test_find_marks_a_link_to_a_known_advisory(monkeypatch: pytest.MonkeyPatch):
    record = {'published': '2026-01-01', 'cwes': [], 'cvss': None, 'products': [], 'text': 'x'}
    ghsa = 'GHSA-aaaa-bbbb-cccc'
    urls = {
        'CVE-2026-1': f'https://github.com/o/r/security/advisories/{ghsa}',
        'CVE-2026-2': 'https://example.com/2',
        'CVE-2026-3': f'https://osv.dev/vulnerability/{ghsa}',
    }
    source = [{**record, 'ids': [i], 'references': [url]} for i, url in urls.items()]
    monkeypatch.setitem(advisories.SOURCES, 'nvd', lambda: iter(source))
    known = {ghsa.lower(), 'cve-2026-1'}

    def links(every: bool) -> dict[str, list[str] | None]:
        found = advisories.find('x', '', set(), ['nvd'], known, every)
        return {r['ids'][0]: r.get('links_to_known') for r in found}

    assert links(every=False) == {'CVE-2026-2': None, 'CVE-2026-3': [ghsa.lower()]}
    assert links(every=True) == {'CVE-2026-1': [ghsa.lower()], 'CVE-2026-2': None, 'CVE-2026-3': [ghsa.lower()]}


def test_the_skills_have_a_name_and_a_description():
    for path in SKILLS.glob('*/SKILL.md'):
        assert re.match(rf'---\nname: {path.parent.name}\ndescription: \S', path.read_text()), path
