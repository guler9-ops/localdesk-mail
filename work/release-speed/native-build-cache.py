#!/usr/bin/env python3
"""Private, content-addressed native builds. Never executes built programs."""
import argparse
import concurrent.futures
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time

VERSION = 1
# This historical result-cache builder remains exactly the two-role profile.
# The explicit three-role graph is always freshly compiled by multifile-build;
# it must never inherit a four-call result solely because helper files exist.
RESULT_CACHE_PROFILE = 'launcher-keychain-v1'
ARCHES = ('arm64', 'x86_64')
ROLES = {'Outlook-Lokal': ('Outlook-Lokal.swift', None, 'de.outlook-lokal.launcher'),
         'Outlook-Schluesselbund': ('Outlook-Schluesselbund.swift', 'OutlookSchluesselbund', 'Outlook-Schluesselbund')}


def fail(message):
    raise RuntimeError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def stamp(path):
    s = path.lstat()
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def digest_file(path):
    if not path.is_file() or path.is_symlink():
        fail('Keine reguläre Builddatei: ' + str(path))
    before = stamp(path)
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    if before != stamp(path):
        fail('Builddatei wurde während des Lesens geändert.')
    return h.hexdigest()


def inventory(root):
    root = root.resolve(strict=True)
    result = []
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in sorted(dirs + files):
            path = Path(directory) / name
            result.append((str(path.relative_to(root)), stamp(path)))
    return sorted(result)


def digest_tree(root):
    root = root.resolve(strict=True)
    root_state = stamp(root)
    before = inventory(root)
    rows = []
    for name, state in before:
        path = root / name
        mode = state[2]
        if stat.S_ISLNK(mode):
            target = path.resolve(strict=True)
            if not target.is_relative_to(root):
                fail('Nicht inventarisierte externe Toolchain-/SDK-Abhängigkeit: ' + str(path))
            rows.append([name, 'link', os.readlink(path), str(target.relative_to(root))])
        elif stat.S_ISREG(mode):
            rows.append([name, 'file', stat.S_IMODE(mode), digest_file(path)])
        elif stat.S_ISDIR(mode):
            rows.append([name, 'directory', stat.S_IMODE(mode)])
        else:
            fail('Unerwarteter Dateityp im Buildkontext.')
    if root_state != stamp(root) or before != inventory(root):
        fail('SDK oder Toolchain wurde während der Inventur geändert.')
    return hashlib.sha256(canonical(rows)).hexdigest(), (root_state, tuple(before))


def command(argv, env, cancel=None):
    argv = [str(value) for value in argv]
    if cancel is None:
        return subprocess.run(argv, env=env, check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True).stdout.strip()
    if cancel.is_set():
        fail('Paralleler Build wurde abgebrochen.')
    child = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    while True:
        try:
            stdout, stderr = child.communicate(timeout=0.1)
            if child.returncode:
                raise subprocess.CalledProcessError(child.returncode, argv, stdout, stderr)
            return stdout.strip()
        except subprocess.TimeoutExpired:
            if cancel.is_set():
                child.kill()
                child.communicate()
                fail('Paralleler Build wurde nach einem Fehler abgebrochen.')


def clean_environment():
    # No inherited SDK/compiler/linker/cache or dynamic-library injection.
    result = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LANG': 'C', 'LC_ALL': 'C'}
    for key in ('HOME', 'TMPDIR', 'DEVELOPER_DIR', 'TOOLCHAINS'):
        if key in os.environ:
            result[key] = os.environ[key]
    return result


def discover(env):
    # Preserve multicall invocation names (swiftc may link to swift-frontend).
    tool = lambda name: Path(command(['/usr/bin/xcrun', '--find', name], env)).absolute()
    swift = tool('swiftc')
    toolchain = next((parent for parent in swift.parents if parent.name.endswith('.xctoolchain')), None)
    if toolchain is None:
        fail('Die vollständige ausgewählte Swifttoolchain ist nicht bestimmbar.')
    return {'swiftc': swift, 'frontend': tool('swift-frontend'), 'clang': tool('clang'), 'ld': tool('ld'),
            'sdk': Path(command(['/usr/bin/xcrun', '--sdk', 'macosx', '--show-sdk-path'], env)).resolve(strict=True),
            'toolchain': toolchain, 'lipo': Path('/usr/bin/lipo'), 'codesign': Path('/usr/bin/codesign'),
            'vtool': Path('/usr/bin/vtool')}


def fingerprint(source, tools, env):
    helper_hash = digest_file(Path(__file__).resolve())
    sdk_hash, sdk_proof = digest_tree(tools['sdk'])
    toolchain_hash, toolchain_proof = digest_tree(tools['toolchain'])
    if helper_hash != digest_file(Path(__file__).resolve()):
        fail('Buildhelper wurde während der Inhaltsprüfung geändert.')
    context = {'version': VERSION, 'helper': helper_hash,
               'sourceRoot': str(source),
               'sources': {name: digest_file(source / row[0]) for name, row in ROLES.items()},
               'paths': {name: str(path) for name, path in tools.items()},
               'sdk': sdk_hash, 'toolchain': toolchain_hash,
               'tools': {name: digest_file(path.resolve(strict=True)) for name, path in tools.items() if name not in ('sdk', 'toolchain')},
               'swiftVersion': command([tools['swiftc'], '--version'], env),
               'system': command(['/usr/bin/sw_vers', '-buildVersion'], env), 'host': platform.machine(),
               'environment': env,
               'flags': {'architectures': ARCHES, 'target': 'ARCH-apple-macos12', 'optimization': '-O',
                         'sdk': str(tools['sdk']), 'modules': {name: row[1] for name, row in ROLES.items()},
                         'signature': 'adhoc;timestamp=none;explicit-identifiers-v1'}}
    return hashlib.sha256(canonical(context)).hexdigest(), context, (sdk_proof, toolchain_proof)


def assert_current(source, tools, env, key, context, proof):
    # Every byte was freshly hashed THIS invocation. This is an after-read
    # mutation fence, never reuse of a previous invocation's metadata digest.
    for name, original in zip(('sdk', 'toolchain'), proof):
        root = tools[name]
        if (stamp(root), tuple(inventory(root))) != original:
            fail('SDK oder Toolchain wurde seit der Inhaltsprüfung geändert.')
    fresh = {**context, 'version': VERSION, 'helper': digest_file(Path(__file__).resolve()),
             'sources': {name: digest_file(source / row[0]) for name, row in ROLES.items()},
             'tools': {name: digest_file(path.resolve(strict=True)) for name, path in tools.items() if name not in ('sdk', 'toolchain')},
             'swiftVersion': command([tools['swiftc'], '--version'], env),
             'system': command(['/usr/bin/sw_vers', '-buildVersion'], env)}
    if hashlib.sha256(canonical(fresh)).hexdigest() != key:
        fail('Buildkontext wurde während der Übernahme geändert.')


def private_directory(path):
    path = Path(path).absolute()
    if path.is_symlink():
        fail('Cache-/Buildverzeichnis darf kein symbolischer Link sein.')
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    s = path.stat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) & 0o077:
        fail('Cache-/Buildverzeichnis muss ausschließlich dem aktuellen Benutzer gehören (0700).')
    return path


def verify_binary(path, arches, tools, env):
    digest = digest_file(path)
    if set(command([tools['lipo'], '-archs', path], env).split()) != set(arches):
        fail('Native Architekturen passen nicht zum Buildvertrag.')
    for arch in arches:
        info = command([tools['vtool'], '-arch', arch, '-show-build', path], env)
        if re.findall(r'\bplatform\s+(\w+)', info) != ['MACOS'] or re.findall(r'\bminos\s+(\S+)', info) != ['12.0']:
            fail('Das native Mindestziel ist nicht macOS12.')
    command([tools['codesign'], '--verify', '--strict', path], env)
    if digest_file(path) != digest:
        fail('Native Binärdatei wurde während der Prüfung geändert.')
    return {'sha256': digest, 'size': path.stat().st_size, 'mode': stat.S_IMODE(path.stat().st_mode), 'arches': list(arches)}


def sign(path, identifier, tools, env):
    command([tools['codesign'], '--force', '--sign', '-', '--timestamp=none', '--identifier', identifier, path], env)


def build(directory, source, tools, env, jobs):
    cancelled = threading.Event()
    job_times = []
    start = time.monotonic()
    def thin(task):
        role, arch = task
        filename, module, identifier = ROLES[role]
        output = directory / (role + '-' + arch)
        argv = [tools['swiftc'], '-O', '-sdk', tools['sdk'], '-module-cache-path', directory / ('modules-' + role + '-' + arch),
                '-target', arch + '-apple-macos12']
        if module:
            argv += ['-module-name', module]
        begin = time.monotonic()
        try:
            command(argv + [source / filename, '-o', output], env, cancel=cancelled)
        except Exception:
            cancelled.set()
            raise
        compiled = time.monotonic()
        sign(output, identifier + '.' + arch, tools, env)
        verified = verify_binary(output, [arch], tools, env)
        job_times.append({'compile': compiled - begin, 'signAndVerify': time.monotonic() - compiled})
        return output.name, verified
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as executor:
        rows = dict(executor.map(thin, [(role, arch) for role in ROLES for arch in ARCHES]))
    thin_done = time.monotonic()
    for role, (_, _, identifier) in ROLES.items():
        output = directory / role
        command([tools['lipo'], '-create', *(directory / (role + '-' + arch) for arch in ARCHES), '-output', output], env)
        sign(output, identifier, tools, env)
        rows[role] = verify_binary(output, ARCHES, tools, env)
    for path in directory.glob('modules-*'):
        shutil.rmtree(path)
    return rows, {'parallelThinWall': thin_done - start,
                  'sumCompile': sum(row['compile'] for row in job_times),
                  'sumThinSignVerify': sum(row['signAndVerify'] for row in job_times),
                  'universalLipoSignVerify': time.monotonic() - thin_done}


def verify_entry(directory, key, tools, env):
    manifest_path = directory / 'manifest.json'
    if manifest_path.is_symlink() or manifest_path.stat().st_size > 32768:
        fail('Ungültiges Cachemanifest.')
    manifest = json.loads(manifest_path.read_text())
    names = {role for role in ROLES} | {role + '-' + arch for role in ROLES for arch in ARCHES}
    if manifest.get('key') != key or manifest.get('version') != VERSION or set(manifest.get('files', {})) != names:
        fail('Cachemanifest passt nicht zum Build.')
    if {path.name for path in directory.iterdir()} != names | {'manifest.json'}:
        fail('Unerwartete Cachedatei.')
    for name in sorted(names):
        arches = ARCHES if name in ROLES else [next(arch for arch in ARCHES if name.endswith('-' + arch))]
        if manifest['files'][name] != verify_binary(directory / name, arches, tools, env):
            fail('Cachebinärdatei stimmt nicht mit ihrem Manifest überein.')
    return manifest


def run(args):
    started = time.monotonic()
    cache = private_directory(args.cache)
    output = private_directory(args.output)
    if any(output.iterdir()):
        fail('Das private Ausgabeziel muss leer sein.')
    source = Path(args.source).resolve(strict=True)
    env = clean_environment()
    tools = discover(env)
    t = time.monotonic()
    key, context, proof = fingerprint(source, tools, env)
    timings = {'fingerprintBefore': time.monotonic() - t}
    lock_path = cache / (key + '.lock')
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'r+') as lock:
        if os.fstat(lock.fileno()).st_uid != os.getuid():
            fail('Fremde Cachesperre.')
        fcntl.flock(lock, fcntl.LOCK_EX)
        entry = cache / key
        hit = False
        t = time.monotonic()
        if entry.exists() or entry.is_symlink():
            try:
                private_directory(entry)
                manifest = verify_entry(entry, key, tools, env)
                hit = True
            except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError):
                # Never follow a forged directory link or retain an old success.
                if entry.is_symlink():
                    entry.unlink()
                else:
                    shutil.rmtree(entry)
        timings['cacheVerification'] = time.monotonic() - t
        if not hit:
            t = time.monotonic()
            with tempfile.TemporaryDirectory(prefix='building-', dir=cache) as temporary:
                stage = Path(temporary)
                files, build_times = build(stage, source, tools, env, args.jobs)
                timings.update(build_times)
                manifest = {'version': VERSION, 'key': key, 'files': files}
                (stage / 'manifest.json').write_bytes(canonical(manifest))
                os.chmod(stage / 'manifest.json', 0o600)
                # Full source/SDK/toolchain barrier BEFORE cache publication.
                fence_start = time.monotonic()
                assert_current(source, tools, env, key, context, proof)
                timings['fingerprintColdFence'] = time.monotonic() - fence_start
                os.rename(stage, entry)
                # TemporaryDirectory cleanup tolerates the moved staging path.
            timings['coldBuildAndFence'] = time.monotonic() - t
        t = time.monotonic()
        for role in ROLES:
            shutil.copyfile(entry / role, output / role)
            os.chmod(output / role, 0o755)
            if verify_binary(output / role, ARCHES, tools, env) != manifest['files'][role]:
                fail('Native Buildkopie ist abgewichen.')
        timings['copyAndVerification'] = time.monotonic() - t
        t = time.monotonic()
        try:
            assert_current(source, tools, env, key, context, proof)
        except Exception:
            for role in ROLES:
                (output / role).unlink(missing_ok=True)
            raise
        # Binary tampering after verification is separately fenced before return.
        for role in ROLES:
            if digest_file(output / role) != manifest['files'][role]['sha256']:
                fail('Native Ausgabe wurde während der Übernahme geändert.')
        timings['fingerprintAfter'] = time.monotonic() - t
    result = {'version': VERSION, 'hit': hit, 'key': key, 'jobs': args.jobs,
              'files': {role: manifest['files'][role] for role in ROLES},
              'timings': {**timings, 'total': time.monotonic() - started}}
    (output / 'build-result.json').write_bytes(canonical(result))
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', default='work')
    parser.add_argument('--cache', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--jobs', type=int, choices=(1, 2, 3, 4), default=2)
    arguments = parser.parse_args()
    try:
        run(arguments)
    except Exception as error:
        # Compiler diagnostics have no credential input; built programs never run.
        if isinstance(error, subprocess.CalledProcessError):
            print(error.stderr, file=__import__('sys').stderr)
        raise
