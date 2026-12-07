#!/usr/bin/env python3
"""Publish one Windows ZIP and six small OpenWrt packages; keep cores separate."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile

REPO = 'YUNGSLXRD/fnport'
ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / 'dist'


def gh(*args):
    return subprocess.check_output(['gh', *args], text=True)


def release(tag):
    try:
        return json.loads(gh('api', f'repos/{REPO}/releases/tags/{tag}'))
    except subprocess.CalledProcessError:
        # GitHub's by-tag endpoint cannot find a draft whose tag has not been
        # created yet. The authenticated list endpoint includes those drafts.
        pages = json.loads(gh('api', '--paginate', '--slurp', f'repos/{REPO}/releases?per_page=100'))
        for page in pages:
            for item in page:
                if item['tag_name'] == tag:
                    return item
        raise


def sha256(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def verify_remote(tag, paths):
    assets = {a['name']: a for a in release(tag)['assets']}
    for path in paths:
        asset = assets.get(path.name)
        if not asset or asset['size'] != path.stat().st_size:
            raise RuntimeError(f'Uploaded asset missing or incomplete: {tag}/{path.name}')
        if asset.get('digest') != 'sha256:' + sha256(path):
            raise RuntimeError(f'Uploaded asset checksum mismatch: {tag}/{path.name}')


def prepare(version):
    # A router revision may change the Go helper. Reuse only the published
    # Windows application and the unchanged, pinned sing-box distribution.
    cache = ROOT / 'dist-previous'
    cache.mkdir(exist_ok=True)
    tag = f'components-{version}'
    archive = f'fnport-windows-{version}.zip'
    gh('release', 'download', version, '--repo', REPO, '--dir', str(cache),
       '--clobber', '--pattern', archive)
    gh('release', 'download', tag, '--repo', REPO, '--dir', str(cache), '--clobber',
       '--pattern', 'fnport-sing-box-linux-*.tar.gz',
       '--pattern', 'fnport-router-core-source-*.tar.gz', '--pattern', 'SHA256SUMS.txt')
    expected = {}
    for line in (cache / 'SHA256SUMS.txt').read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        expected[name.removeprefix('*')] = digest
    cores = sorted(cache.glob('fnport-sing-box-linux-*.tar.gz'))
    sources = sorted(cache.glob('fnport-router-core-source-*.tar.gz'))
    if len(cores) != 7 or len(sources) != 1 or len(list(DIST.glob('fnport-connections-linux-*.tar.gz'))) != 7:
        raise RuntimeError('Expected seven new helpers, seven pinned cores and one source archive')
    verify_remote(version, [cache / archive])
    verify_remote(tag, [*cores, *sources, cache / 'SHA256SUMS.txt'])
    for path in [cache / archive, *cores, *sources]:
        if sha256(path) != expected.get(path.name):
            raise RuntimeError(f'Previous release checksum mismatch: {path.name}')
    # Do not combine the new helper with an older, incompatible core.
    if not (DIST / sources[0].name).is_file() or sha256(DIST / sources[0].name) != expected[sources[0].name]:
        raise RuntimeError('Core source changed: publish a new release instead')
    for path in [cache / archive, *cores, *sources]:
        path.replace(DIST / path.name)
    print('Verified and reused Windows ZIP, seven router cores and source archive')


def public_packages(version):
    """Keep Windows first alphabetically and hide SDK timestamps in translation names."""
    patterns = ('fnport-*.apk', 'fnport_*.ipk', 'luci-app-fnport-*.apk',
                'luci-app-fnport_*.ipk', 'luci-i18n-fnport-ru-*.apk',
                'luci-i18n-fnport-ru_*.ipk')
    paths = []
    for pattern in patterns:
        candidates = sorted(DIST.glob(pattern))
        if len(candidates) != 1:
            raise RuntimeError(f'Expected one package matching {pattern}, found {len(candidates)}')
        source = candidates[0]
        name = source.name
        if name.startswith('luci-i18n-fnport-ru'):
            name = ('luci-i18n-fnport-ru-' + version.removeprefix('v') + '.apk'
                    if name.endswith('.apk') else
                    'luci-i18n-fnport-ru_' + version.removeprefix('v') + '_all.ipk')
        elif not re.fullmatch(r'(?:fnport|luci-app-fnport)[-_]' + re.escape(version.removeprefix('v')) + r'-r[0-9]+(?:_all)?\.(?:apk|ipk)', name):
            raise RuntimeError(f'Package version does not match {version}: {name}')
        target = DIST / ('openwrt-' + name)
        shutil.copyfile(source, target)
        paths.append(target)
    return paths


def verify_checksums(paths):
    expected = {}
    for line in (DIST / 'SHA256SUMS.txt').read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        expected[name.removeprefix('*')] = digest
    files = [p for p in paths if p.name != 'SHA256SUMS.txt']
    if set(expected) != {p.name for p in files}:
        raise RuntimeError('Checksum list does not cover the exact public and component files')
    for path in files:
        if sha256(path) != expected[path.name]:
            raise RuntimeError(f'Local checksum mismatch: {path.name}')


def publish(version, revision=False):
    archive = DIST / f'fnport-windows-{version}.zip'
    with zipfile.ZipFile(archive) as zipped:
        names = zipped.namelist()
        if 'fnport/fnport.exe' not in names:
            raise RuntimeError('Windows application missing')
        if any('license' in name.lower() or 'libcronet' in name.lower() or name.lower().endswith('readme.md') for name in names):
            raise RuntimeError('Loose license, readme or libcronet file remains in the Windows ZIP')
        exe = zipped.read('fnport/fnport.exe')
        for notice in (b'== sing-box', b'GNU GENERAL PUBLIC LICENSE', b'Source revision: c005f35300ce76427dc285481ec5695f5b179cd2'):
            if notice not in exe:
                raise RuntimeError('Bundled core license or source notice missing from fnport.exe')
    public = [archive, *public_packages(version)]
    components = sorted(p for p in DIST.iterdir() if p.is_file() and p not in public)
    if len(components) != 22 or not (DIST / 'SHA256SUMS.txt').is_file():
        raise RuntimeError('Incomplete router packages, cores or checksum list')
    verify_checksums([*public, *components])
    public_names = {p.name for p in public}
    if sorted(public_names)[0] != archive.name:
        raise RuntimeError('Windows ZIP would not appear first in the download list')
    tag = f'components-{version}'
    if revision:
        # Never change the tag, application, or pinned core assets in this path.
        changed = [p for p in components if p.name.endswith(('.ipk', '.apk')) or
                   p.name.startswith('fnport-connections-linux-') or p.name == 'SHA256SUMS.txt']
        if len(changed) != 14:
            raise RuntimeError('Incomplete OpenWrt revision')
        verify_remote(version, [archive])
        verify_remote(tag, [p for p in components if p not in changed])
        gh('release', 'upload', tag, '--repo', REPO, '--clobber', *(str(p) for p in changed))
        verify_remote(tag, components)
        gh('release', 'upload', version, '--repo', REPO, '--clobber', *(str(p) for p in public[1:]))
        verify_remote(version, public)
        # Each package manager must see exactly one package per name.
        for target, paths in [(version, public), (tag, components)]:
            keep = {p.name for p in paths}
            for asset in release(target)['assets']:
                name = asset['name']
                if name not in keep and re.fullmatch(r'(?:openwrt-)?(?:fnport|luci-app-fnport|luci-i18n-fnport-ru)[-_][0-9][\w.~+-]*\.(?:apk|ipk)', name):
                    gh('release', 'delete-asset', target, name, '--repo', REPO, '--yes')
        notes = ROOT / 'docs' / f'release-{version.removeprefix("v")}.md'
        gh('release', 'edit', version, '--repo', REPO, '--notes-file', str(notes))
        print(f'Updated only OpenWrt packages and helpers for {version}')
        return
    try:
        release(tag)
    except subprocess.CalledProcessError:
        gh('release', 'create', tag, '--repo', REPO, '--target', os.environ['GITHUB_SHA'],
           '--title', f'Компоненты fnport {version.removeprefix("v")}', '--draft',
           '--notes', 'Служебный выпуск для установщика OpenWrt. Обычная загрузка Windows находится в основном релизе. Эти файлы не нужно скачивать все вместе.')
    gh('release', 'upload', tag, '--repo', REPO, '--clobber', *(str(p) for p in components))
    verify_remote(tag, components)
    gh('release', 'edit', tag, '--repo', REPO, '--draft=false', '--latest=false')
    notes = ROOT / 'docs' / f'release-{version.removeprefix("v")}.md'
    try:
        release(version)
    except subprocess.CalledProcessError:
        gh('release', 'create', version, '--repo', REPO, '--target', os.environ['GITHUB_SHA'],
           '--draft', '--title', f'fnport {version.removeprefix("v")}', '--notes-file', str(notes))
    gh('release', 'upload', version, '--repo', REPO, '--clobber', *(str(p) for p in public))
    verify_remote(version, public)
    # Remove old technical attachments only after every replacement has been
    # uploaded and checked by its server-side SHA-256 digest.
    for asset in release(version)['assets']:
        if asset['name'] not in public_names:
            gh('release', 'delete-asset', version, asset['name'], '--repo', REPO, '--yes')
    gh('release', 'edit', version, '--repo', REPO, '--title', f'fnport {version.removeprefix("v")}',
       '--notes-file', str(notes), '--draft=false', '--latest=true')
    if {a['name'] for a in release(version)['assets']} != public_names:
        raise RuntimeError('Public release still contains extra attachments')
    print(f'Published {version}: Windows ZIP first, six OpenWrt packages; cores in {tag}')


if __name__ == '__main__':
    if len(sys.argv) != 3 or not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', sys.argv[2]):
        raise SystemExit('usage: release-layout.py prepare|public-packages|publish|publish-revision vMAJOR.MINOR.PATCH')
    actions = {'prepare': prepare, 'public-packages': public_packages, 'publish': publish,
               'publish-revision': lambda version: publish(version, revision=True)}
    if sys.argv[1] not in actions:
        raise SystemExit('unknown action')
    actions[sys.argv[1]](sys.argv[2])
