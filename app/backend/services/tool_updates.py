"""Versioned scanner updates. Standard library only; also runs in the updater container."""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import uuid
import zipfile

ROOT = Path(os.getenv('LIANSEC_UPDATES_DIR', '/app/tool-updates'))
ENGINES = {
    'grype': ('anchore/grype', r'_linux_amd64.tar.gz$'),
    'syft': ('anchore/syft', r'_linux_amd64.tar.gz$'),
    'trivy': ('aquasecurity/trivy', r'_Linux-64bit.tar.gz$'),
    'gitleaks': ('gitleaks/gitleaks', r'_linux_x64.tar.gz$'),
    'nuclei': ('projectdiscovery/nuclei', r'_linux_amd64.zip$'),
    'tflint': ('terraform-linters/tflint', r'_linux_amd64.zip$'),
    'kubesec': ('controlplaneio/kubesec', r'_linux_amd64.tar.gz$'),
}
PYTHON_ENGINES = ('semgrep', 'checkov')
RULES = {'semgrep-rules': ('semgrep/semgrep-rules', 'develop'),
         'nuclei-templates': ('projectdiscovery/nuclei-templates', 'main'),
         'nikto': ('sullo/nikto', 'main')}
GROUPS = {'engines': list(ENGINES) + list(PYTHON_ENGINES),
          'data': ['grype-db', 'trivy-db', *RULES]}


def read(name, default=None):
    try:
        return json.loads((ROOT/name).read_text())
    except FileNotFoundError:
        return {} if default is None else default


def write(name, value):
    ROOT.mkdir(parents=True, exist_ok=True)
    p = ROOT/(name+'.'+uuid.uuid4().hex+'.tmp')
    p.write_text(json.dumps(value, ensure_ascii=False, indent=2))
    p.chmod(0o644)
    os.replace(p, ROOT/name)


@contextlib.contextmanager
def lock(name, exclusive=True, blocking=True):
    ROOT.mkdir(parents=True, exist_ok=True)
    with (ROOT/name).open('a+' if exclusive or not (ROOT/name).exists() else 'r') as f:
        fcntl.flock(f, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) |
                    (0 if blocking else fcntl.LOCK_NB))
        yield


def settings():
    saved = read('settings.json')
    return {g: {'enabled': saved.get(g, {}).get('enabled', False),
                'interval_days': saved.get(g, {}).get('interval_days', 7)} for g in GROUPS}


def configure(value):
    if set(value) != set(GROUPS):
        raise ValueError('必须同时提供漏洞库和引擎的更新设置')
    for group in value.values():
        if type(group.get('enabled')) is not bool or type(group.get('interval_days')) is not int:
            raise ValueError('更新开关必须为布尔值，间隔必须为整数')
        if not 1 <= group['interval_days'] <= 365:
            raise ValueError('更新间隔必须为 1–365 天')
    with lock('settings.lock'):
        write('settings.json', value)


def request_update(group):
    if group not in GROUPS:
        raise ValueError('未知更新类型')
    with lock('requests.lock'):
        pending = read('requests.json')
        pending[group] = uuid.uuid4().hex
        write('requests.json', pending)


def status():
    result = read('status.json')
    result.update(settings=settings(), catalog=read('catalog.json'),
                  pending=list(read('requests.json')), supported=GROUPS)
    try: heartbeat = (ROOT/'heartbeat').stat().st_mtime
    except FileNotFoundError: heartbeat = 0
    result['updater_online'] = time.time()-heartbeat < 180
    return result


def fetch(url, path=None):
    request = urllib.request.Request(url, headers={'User-Agent': 'LianSec-updater', 'Accept': 'application/vnd.github+json' if 'api.github.com' in url else '*/*'})
    with urllib.request.urlopen(request, timeout=120) as response:
        if path is None:
            return response.read(8*1024*1024)
        with path.open('wb') as stream:
            shutil.copyfileobj(response, stream)
    return digest(path)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def command(args, env=None, timeout=1200, allowed=(0,)):
    # No shell interpolation. Logs contain tool diagnostics, never application credentials.
    r = subprocess.run([str(a) for a in args], env=env, capture_output=True,
                       text=True, errors='replace', timeout=timeout)
    if r.returncode not in allowed:
        raise RuntimeError(f'{Path(str(args[0])).name} 返回 {r.returncode}: '+(r.stderr or r.stdout)[-1200:])
    return r.stdout.strip() or r.stderr.strip()


def original(name):
    return '/usr/local/bin/'+name


def executable(name, catalog=None):
    entry = (catalog if catalog is not None else read('catalog.json')).get(name, {})
    return entry.get('executable', original(name))


def unpack(archive, destination):
    destination.mkdir(parents=True, exist_ok=True)
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            for item in z.infolist():
                target = (destination/item.filename).resolve()
                if not target.is_relative_to(destination.resolve()) or (item.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError('更新压缩包包含不安全路径')
            z.extractall(destination)
    else:
        with tarfile.open(archive) as t:
            # Source/rule bundles need only regular files and directories.
            for member in t.getmembers():
                if not (member.isfile() or member.isdir()):
                    raise ValueError('更新压缩包包含链接或特殊文件')
                if not (destination/member.name).resolve().is_relative_to(destination.resolve()):
                    raise ValueError('更新压缩包包含不安全路径')
            t.extractall(destination, filter='data')


def smoke(name, exe, directory):
    """Exercise the CLI/output contract on local fixtures before activation."""
    fixture = directory/'smoke'; fixture.mkdir()
    if name == 'semgrep':
        (fixture/'sample.py').write_text('print("update-check")\n')
        rule = fixture/'rule.json'
        rule.write_text(json.dumps({'rules': [{'id': 'update-check', 'languages': ['python'], 'severity': 'INFO', 'message': 'fixture', 'pattern': 'print(...)'}]}))
        result = json.loads(command([exe, '--config', rule, '--json', '--metrics=off', '--disable-version-check', fixture/'sample.py']))
        if not result.get('results'): raise ValueError('Semgrep 本地规则回归未产生预期发现')
    elif name == 'gitleaks':
        (fixture/'sample.txt').write_text('LIANSEC_UPDATE_FIXTURE_12345678')
        rule = directory/'gitleaks.toml'
        rule.write_text('[[rules]]\nid="update-fixture"\ndescription="fixture"\nregex="LIANSEC_UPDATE_FIXTURE_[0-9]+"\n')
        report = directory/'gitleaks.json'
        command([exe, 'detect', '--no-git', '--source', fixture, '--config', rule, '--report-format', 'json', '--report-path', report], allowed=(0, 1))
        if not json.loads(report.read_text()): raise ValueError('Gitleaks 本地规则回归未产生预期发现')
    elif name == 'syft':
        result = json.loads(command([exe, 'dir:'+str(fixture), '-o', 'json']))
        if 'artifacts' not in result: raise ValueError('Syft JSON 输出不兼容')
    elif name == 'tflint':
        result = json.loads(command([exe, '--chdir='+str(fixture), '--format=json']))
        if 'issues' not in result: raise ValueError('TFLint JSON 输出不兼容')
    elif name == 'kubesec':
        manifest = fixture/'pod.yaml'
        manifest.write_text('apiVersion: v1\nkind: Pod\nmetadata:\n  name: fixture\nspec:\n  containers:\n  - name: fixture\n    image: nginx:1.27\n')
        if not isinstance(json.loads(command([exe, 'scan', manifest], allowed=(0, 1, 2))), list):
            raise ValueError('Kubesec JSON 输出不兼容')
    elif name == 'checkov':
        (fixture/'main.tf').write_text('resource "aws_s3_bucket" "fixture" { bucket = "liansec-update-fixture" }\n')
        result = json.loads(command([exe, '-d', fixture, '--framework', 'terraform', '--quiet', '--output', 'json'], allowed=(0, 1), timeout=180))
        if not isinstance(result, (dict, list)): raise ValueError('Checkov JSON 输出不兼容')
    elif name == 'nuclei':
        template = fixture/'template.yaml'
        template.write_text('id: liansec-update-fixture\ninfo:\n  name: Update fixture\n  author: liansec\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/"\n    matchers:\n      - type: status\n        status: [200]\n')
        command([exe, '-validate', '-t', template, '-duc'], timeout=120)


def binary(name, directory):
    repo, pattern = ENGINES[name]
    release = json.loads(fetch(f'https://api.github.com/repos/{repo}/releases/latest'))
    existing = read('catalog.json').get(name, {})
    if existing.get('version') == release['tag_name'] and Path(existing.get('executable', '')).is_file():
        return existing
    assets = release['assets']
    asset = next(a for a in assets if re.search(pattern, a['name']))
    archive = directory/'download'
    sha = fetch(asset['browser_download_url'], archive)
    expected = (asset.get('digest') or '').removeprefix('sha256:')
    if not re.fullmatch('[0-9a-f]{64}', expected):
        checks = next(a for a in assets if re.search(r'(checksums|sha256sums).*\.txt$', a['name'], re.I))
        lines = fetch(checks['browser_download_url']).decode().splitlines()
        expected = next(line.split()[0] for line in lines if line.split()[-1].lstrip('*') == asset['name'])
    if sha != expected:
        raise ValueError('官方 SHA256 校验失败')
    unpack(archive, directory/'unpacked')
    matches = [p for p in (directory/'unpacked').rglob(name) if p.is_file()]
    if len(matches) != 1:
        raise ValueError('无法唯一识别扫描引擎文件')
    target = directory/name
    shutil.copy2(matches[0], target)
    target.chmod(0o755)
    version_args = ['version'] if name in ('grype', 'syft', 'gitleaks', 'kubesec') else ['--version']
    if name == 'nuclei': version_args = ['-version']
    version = command([target, *version_args], timeout=60)
    smoke(name, target, directory)
    archive.unlink()
    shutil.rmtree(directory/'unpacked')
    return {'version': release['tag_name'], 'reported_version': version[:300],
            'executable': str(target), 'url': asset['browser_download_url'], 'sha256': sha}


def python_engine(name, directory):
    info = json.loads(fetch(f'https://pypi.org/pypi/{name}/json'))
    version = info['info']['version']
    existing = read('catalog.json').get(name, {})
    if existing.get('version') == version and Path(existing.get('executable', '')).is_file():
        return existing
    command([sys.executable, '-m', 'venv', directory/'venv'])
    pip = directory/'venv/bin/pip'
    command([pip, 'install', '--index-url', 'https://pypi.org/simple', '--disable-pip-version-check',
             '--no-cache-dir', '--report', directory/'pip-report.json', f'{name}=={version}'], timeout=1800)
    command([pip, 'check'])
    exe = directory/'venv/bin'/name
    reported = command([exe, *(['--disable-version-check'] if name == 'semgrep' else []), '--version'], timeout=120)
    smoke(name, exe, directory)
    return {'version': version, 'executable': str(exe), 'reported_version': reported[:300],
            'url': f'https://pypi.org/project/{name}/{version}/', 'dependency_hashes': str(directory/'pip-report.json')}


def rules(name, directory, catalog):
    repo, branch = RULES[name]
    commit = json.loads(fetch(f'https://api.github.com/repos/{repo}/commits/{branch}'))['sha']
    existing = catalog.get(name, {})
    if existing.get('version') == commit and Path(existing.get('path', '')).is_dir():
        return existing
    url = f'https://codeload.github.com/{repo}/tar.gz/{commit}'
    archive = directory/'download'
    digest = fetch(url, archive)
    unpack(archive, directory/'source')
    source = next((directory/'source').iterdir())
    if name == 'semgrep-rules':
        if not (source/'generic').is_dir(): raise ValueError('Semgrep 规则目录缺失')
        directories = ('generic', 'python', 'java', 'kotlin', 'javascript', 'go', 'rust', 'c', 'solidity', 'terraform', 'dockerfile', 'swift', 'html')
        configs = [arg for name in directories if (source/name).is_dir() for arg in ('--config', source/name)]
        command([executable('semgrep', catalog), '--validate', *configs, '--metrics=off', '--disable-version-check'], timeout=1800)
    elif name == 'nuclei-templates':
        command([executable('nuclei', catalog), '-validate', '-t', source, '-ud', source, '-duc'], timeout=1800)
    else:
        command(['perl', source/'program/nikto.pl', '-Version'], timeout=60)
    archive.unlink()
    result = {'version': commit, 'path': str(source), 'url': url, 'sha256': digest}
    if name == 'nikto': result['executable'] = str(source/'program/nikto.pl'); (source/'program/nikto.pl').chmod(0o755)
    return result


def database(name, directory, catalog):
    env = dict(os.environ)
    if name == 'grype-db':
        env.update(GRYPE_DB_CACHE_DIR=str(directory/'cache'), GRYPE_DB_AUTO_UPDATE='false')
        command([executable('grype', catalog), 'db', 'update'], env=env)
        command([executable('grype', catalog), 'db', 'status'], env=env, timeout=60)
        url = 'https://grype.anchore.io/databases'
    else:
        env['TRIVY_CACHE_DIR'] = str(directory/'cache')
        env.pop('TRIVY_SKIP_DB_UPDATE', None)
        for flag in ('--download-db-only', '--download-java-db-only'):
            repository = ('--java-db-repository', 'ghcr.io/aquasecurity/trivy-java-db:1') if 'java' in flag else ('--db-repository', 'ghcr.io/aquasecurity/trivy-db:2')
            command([executable('trivy', catalog), 'image', flag, *repository, '--cache-dir', directory/'cache'], env=env)
        for relative in ('db/trivy.db', 'db/metadata.json', 'java-db/trivy-java.db', 'java-db/metadata.json'):
            if not (directory/'cache'/relative).is_file(): raise ValueError('Trivy 下载未生成完整数据库')
        url = 'https://github.com/aquasecurity/trivy-db; https://github.com/aquasecurity/trivy-java-db'
    hashes = {str(p.relative_to(directory)): digest(p)
              for p in (directory/'cache').rglob('*') if p.is_file()}
    return {'version': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'path': str(directory/'cache'),
            'url': url, 'sha256_files': hashes}


def update_component(name):
    catalog = read('catalog.json')
    directory = ROOT/'versions'/f'{name}-{uuid.uuid4().hex}'
    directory.mkdir(parents=True)
    try:
        if name in ENGINES: result = binary(name, directory)
        elif name in PYTHON_ENGINES: result = python_engine(name, directory)
        elif name in RULES: result = rules(name, directory, catalog)
        else: result = database(name, directory, catalog)
        if result.get('directory'):
            shutil.rmtree(directory)
            return result
        result.update(directory=str(directory), updated_at=time.time())
        additions = {name: result}
        # Engine and compatible database are published in one catalog transaction.
        if name in ('grype', 'trivy'):
            existing_db = catalog.get(name+'-db', {}).get('path')
            compatible = False
            if existing_db:
                try:
                    env = dict(os.environ)
                    if name == 'grype':
                        env.update(GRYPE_DB_CACHE_DIR=existing_db, GRYPE_DB_AUTO_UPDATE='false')
                        command([result['executable'], 'db', 'status'], env=env, timeout=60)
                    else:
                        sbom = directory/'empty.cdx.json'
                        sbom.write_text(json.dumps({'bomFormat':'CycloneDX','specVersion':'1.5','version':1,'components':[]}))
                        command([result['executable'], 'sbom', '--skip-db-update', '--skip-java-db-update', '--offline-scan', '--cache-dir', existing_db, '--format', 'json', sbom], timeout=120)
                    compatible = True
                except (RuntimeError, subprocess.TimeoutExpired): pass
            if not compatible:
                db_dir = directory/'database'; db_dir.mkdir()
                db = database(name+'-db', db_dir, {**catalog, **additions})
                db.update(directory=str(directory), updated_at=time.time())
                additions[name+'-db'] = db
        # Every managed invocation holds a shared lock until it exits. Publication
        # waits for readers; downloads never change a database in use.
        with lock('runtime.lock'):
            catalog = read('catalog.json')
            old = read('previous.json')
            old.update({key: catalog[key] for key in additions if key in catalog})
            write('previous.json', old)
            write('catalog.json', {**catalog, **additions})
            # Readers are idle under this lock. Keep each component's previous
            # release as well as current releases; never clean outside versions/.
            keep = {v['directory'] for v in [*old.values(), *{**catalog, **additions}.values()]}
            for candidate in (ROOT/'versions').iterdir():
                if candidate.is_dir() and str(candidate) not in keep:
                    shutil.rmtree(candidate, ignore_errors=True)
        return result
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise


def tick():
    with lock('updater.lock', blocking=False):
        state = read('status.json'); now = time.time()
        state['heartbeat'] = now
        write('status.json', state)
        config = settings()
        requests = read('requests.json')
        for group, components in GROUPS.items():
            previous = state.get(group, {})
            if previous.get('status') == 'running':
                previous.update(status='failed', retry_at=now,
                                errors={name: '上次更新被中断，自动重试' for name in components})
            last = previous.get('last_success', state.setdefault('installed_at', now))
            due = last + config[group]['interval_days']*86400
            previous['next_due'] = due if config[group]['enabled'] else None
            state[group] = previous
            manual = requests.get(group)
            retry_due = previous.get('retry_at')
            automatic = config[group]['enabled'] and now >= (retry_due or due)
            if not manual and not automatic: continue
            if manual:
                with lock('requests.lock'):
                    pending = read('requests.json')
                    if pending.get(group) == manual:
                        pending.pop(group); write('requests.json', pending)
            retry_components = list(previous.get('errors', {})) if retry_due and not manual else components
            previous.update(status='running', started_at=now, errors={}, current_component=None, retry_at=None)
            write('status.json', state)
            for name in retry_components:
                previous['current_component'] = name; state['heartbeat'] = time.time()
                write('status.json', state)
                try:
                    update_component(name)
                except Exception as exc:
                    previous['errors'][name] = (str(exc) or type(exc).__name__)[:1500]
                state['heartbeat'] = time.time(); write('status.json', state)
            previous['current_component'] = None
            previous['finished_at'] = time.time()
            if previous['errors']:
                previous.update(status='partial' if len(previous['errors']) < len(components) else 'failed', retry_at=time.time()+3600)
            else:
                previous.update(status='success', last_success=time.time(), retry_at=None)
            write('status.json', state)
        state['heartbeat'] = time.time(); write('status.json', state)


def launch(name, args):
    # A read lock spans the subprocess, including its rule and DB file reads.
    import signal
    with lock('runtime.lock', exclusive=False):
        catalog = read('catalog.json'); env = dict(os.environ)
        if name == 'semgrep' and '--disable-version-check' not in args:
            args = [*args, '--disable-version-check']
        if 'grype-db' in catalog: env['GRYPE_DB_CACHE_DIR'] = catalog['grype-db']['path']
        if 'trivy-db' in catalog:
            env['TRIVY_CACHE_DIR'] = catalog['trivy-db']['path']
            if '--cache-dir' in args:
                i = args.index('--cache-dir'); args[i+1] = env['TRIVY_CACHE_DIR']
        if name == 'semgrep' and 'semgrep-rules' in catalog:
            args = [a.replace('/app/semgrep-rules', catalog['semgrep-rules']['path'], 1)
                    if a.startswith('/app/semgrep-rules') else a for a in args]
        if name == 'nuclei' and 'nuclei-templates' in catalog and not any(a in args for a in ('-t', '-templates', '-version', '-h', '-help')):
            args = [*args, '-t', catalog['nuclei-templates']['path'], '-duc']
        if name == 'nuclei' and 'nuclei-templates' in catalog and not any(a in args for a in ('-ud', '-update-template-dir')):
            args = [*args, '-ud', catalog['nuclei-templates']['path'], '-duc']
        env.update(GRYPE_DB_AUTO_UPDATE='false', TRIVY_SKIP_DB_UPDATE='true', NUCLEI_DISABLE_UPDATE_CHECK='true')
        exe = executable(name, catalog)
        def child_setup():
            import ctypes
            ctypes.CDLL(None).prctl(1, signal.SIGKILL)
        child = subprocess.Popen([exe, *args], env=env, preexec_fn=child_setup)
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda s, f: child.send_signal(s))
        return child.wait()


def serve():
    # Separate heartbeat so long downloads/validation do not look offline.
    import threading
    def heartbeat():
        while True:
            (ROOT/'heartbeat').touch(); time.sleep(30)
    ROOT.mkdir(parents=True, exist_ok=True)
    (ROOT/'runtime.lock').touch()
    threading.Thread(target=heartbeat, daemon=True).start()
    while True:
        try: tick()
        except BlockingIOError: pass
        except Exception as exc: print(f'更新服务错误: {exc}', flush=True)
        time.sleep(60)


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'serve': serve()
    else: sys.exit(launch(Path(sys.argv[0]).name, sys.argv[1:]))
