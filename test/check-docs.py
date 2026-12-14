"""Verify runnable manifests and the static website without network access."""
import argparse
from html.parser import HTMLParser
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import urljoin, urlsplit, unquote


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.ids = set()
        self.links = []
        self.feed(path.read_text())

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        self.ids.add(values.get('id'))
        if tag in ('a', 'img'):
            self.links.append(values.get('href') or values.get('src') or '')


def check_site(root):
    pages = {p: Page(p) for p in root.rglob('*.html')}
    assert pages
    repo = Path(__file__).resolve().parents[1]
    schema = Path('schema/cell.v1alpha1.json')
    assert (root / schema).read_bytes() == (repo / schema).read_bytes()
    for source in (repo / 'docs/images/ui').glob('*.png'):
        assert (root / 'images/ui' / source.name).read_bytes() == source.read_bytes(), source
    for source, page in pages.items():
        for link in page.links:
            url = urlsplit(urljoin('/' + str(source.relative_to(root)), link))
            if url.scheme or url.netloc:
                continue
            target = root / unquote(url.path.lstrip('/'))
            if target.is_dir():
                target /= 'index.html'
            assert target.exists(), (source, link)
            if target in pages and url.fragment:
                assert unquote(url.fragment) in pages[target].ids, (source, link)


def check_cells(cell):
    def validate(path):
        subprocess.run([cell, 'validate', '-c', path], check=True)

    for path in [*Path('examples').glob('*.yaml'), *Path('deploy/compose/cells').glob('*.yaml')]:
        validate(path)
    for path in [Path('README.md'), *Path('docs').rglob('*.md')]:
        for manifest in re.findall(r'```ya?ml\n(.*?)```', path.read_text(), re.S):
            if 'kind: Cell' not in manifest:
                continue
            if path.name == 'quickstart.md':
                assert manifest == Path('examples/quickstart.yaml').read_text()
            print(path, flush=True)
            with tempfile.NamedTemporaryFile('w') as tmp:
                tmp.write(manifest)
                tmp.flush()
                validate(tmp.name)


args = argparse.ArgumentParser()
args.add_argument('--cell')
args.add_argument('--site', type=Path)
options = args.parse_args()
if options.cell:
    check_cells(options.cell)
if options.site:
    check_site(options.site)
