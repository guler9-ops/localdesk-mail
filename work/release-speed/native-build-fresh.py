#!/usr/bin/env python3
"""Always compile sources; retain only the compiler-managed module cache."""
import argparse
import concurrent.futures
import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import threading
import time

spec = importlib.util.spec_from_file_location('native_build_support', Path(__file__).with_name('native-build-cache.py'))
support = importlib.util.module_from_spec(spec)
spec.loader.exec_module(support)


def source_record(path):
    before = support.stamp(path)
    digest = support.digest_file(path)
    if support.stamp(path) != before:
        support.fail('Quelldatei wurde während ihrer stabilen Lesung geändert.')
    return {'sha256': digest, 'stat': list(before)}


def source_context(source, tools, env):
    return {'helpers': [support.digest_file(Path(__file__).resolve()), support.digest_file(Path(support.__file__).resolve())],
            'sourceRoot': str(source), 'sources': {role: source_record(source / row[0]) for role, row in support.ROLES.items()},
            'paths': {name: str(path) for name, path in tools.items()},
            'toolBytes': {name: support.digest_file(path.resolve(strict=True)) for name, path in tools.items() if name not in ('sdk', 'toolchain')},
            'sdkSettings': support.digest_file(tools['sdk'] / 'SDKSettings.json'),
            'swift': support.command([tools['swiftc'], '--version'], env),
            'system': support.command(['/usr/bin/sw_vers', '-buildVersion'], env), 'environment': env,
            'flags': {'arches': support.ARCHES, 'target': 'ARCH-apple-macos12', 'optimization': '-O',
                      'modules': {role: row[1] for role, row in support.ROLES.items()}, 'signature': 'adhoc-explicit-identifiers'}}


def compile_process(argv, env, cancelled):
    if cancelled.is_set():
        support.fail('Native Kompilierung wurde abgebrochen.')
    child = subprocess.Popen(list(map(str, argv)), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, start_new_session=True)
    try:
        while True:
            try:
                stdout, stderr = child.communicate(timeout=0.1)
                if child.returncode:
                    raise subprocess.CalledProcessError(child.returncode, argv, stdout, stderr)
                return
            except subprocess.TimeoutExpired:
                if cancelled.is_set():
                    os.killpg(child.pid, signal.SIGKILL)
                    child.communicate()
                    support.fail('Parallele Kompilierung nach Fehler beendet.')
    except BaseException:
        cancelled.set()
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.communicate()
        raise


def _retired_single_file_builder(args):
    raise RuntimeError("Single-file native build retired; use explicit reviewed registry")
    start = time.monotonic()
    output = support.private_directory(args.output)
    if any(output.iterdir()):
        support.fail('Das private Ausgabeziel muss leer sein.')
    cache = support.private_directory(args.modules)
    source = Path(args.source).resolve(strict=True)
    env = support.clean_environment()
    tools = support.discover(env)
    before = source_context(source, tools, env)
    # Compiler-managed modules are not reusable build results. The compiler
    # remains responsible for header/module dependency validation on every run.
    key = hashlib.sha256(support.canonical({name: value for name, value in before.items() if name not in ('sources', 'sourceRoot')})).hexdigest()
    module_root = support.private_directory(cache / key)
    fd = os.open(cache / (key + '.lock'), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'r+') as lock:
        if os.fstat(lock.fileno()).st_uid != os.getuid():
            support.fail('Fremde Modulsperre.')
        fcntl.flock(lock, fcntl.LOCK_EX)
        cancelled = threading.Event()
        rows, job_times = {}, []
        def thin(job):
            role, arch = job
            filename, module, identifier = support.ROLES[role]
            target = output / (role + '-' + arch)
            modules = support.private_directory(module_root / (role + '-' + arch))
            argv = [tools['swiftc'], '-O', '-sdk', tools['sdk'], '-module-cache-path', modules,
                    '-target', arch + '-apple-macos12']
            if module:
                argv += ['-module-name', module]
            t = time.monotonic()
            compile_process(argv + [source / filename, '-o', target], env, cancelled)
            compiled = time.monotonic()
            try:
                support.sign(target, identifier + '.' + arch, tools, env)
                proof = support.verify_binary(target, [arch], tools, env)
            except BaseException:
                cancelled.set()
                raise
            job_times.append({'compile': compiled-t, 'signAndVerify': time.monotonic()-compiled})
            return target.name, proof
        compile_start = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as workers:
            rows.update(workers.map(thin, [(role, arch) for role in support.ROLES for arch in support.ARCHES]))
        thin_wall = time.monotonic() - compile_start
        t = time.monotonic()
        for role, (_, _, identifier) in support.ROLES.items():
            target = output / role
            support.command([tools['lipo'], '-create', *(output / (role+'-'+arch) for arch in support.ARCHES), '-output', target], env)
            support.sign(target, identifier, tools, env)
            rows[role] = support.verify_binary(target, support.ARCHES, tools, env)
        universal_time = time.monotonic()-t
        if source_context(source, tools, env) != before:
            support.fail('Quellen, Helper oder ausgewählter Compilerkontext wurden während des Builds geändert.')
        for name, proof in rows.items():
            if support.digest_file(output/name) != proof['sha256']:
                support.fail('Native Ausgabe wurde während des Builds geändert.')
    result = {'version': 1, 'mode': 'always-compile', 'compilerInvocations': 4, 'jobs': args.jobs,
              'moduleCacheKey': key, 'files': rows, 'context': before,
              'timings': {'thinWall': thin_wall, 'sumCompile': sum(row['compile'] for row in job_times),
                          'sumThinSignVerify': sum(row['signAndVerify'] for row in job_times),
                          'universalSignVerify': universal_time, 'total': time.monotonic()-start}}
    (output/'build-result.json').write_bytes(support.canonical(result))
    print(json.dumps(result, sort_keys=True))



def run(args):
    source=Path(args.source).resolve(strict=True)
    if source.name!='work' or not source.is_dir():raise ValueError('--source must identify the workspace work directory')
    if not getattr(args,'registry',None):raise ValueError('Explicit native source registry required')
    pipeline=Path(__file__).resolve().parent.parent/'native-multifile-build/fresh-build.py'
    spec=importlib.util.spec_from_file_location('native_multifile_pipeline',pipeline)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    forwarded=argparse.Namespace(root=str(source.parent),registry=args.registry,modules=args.modules,output=args.output,jobs=args.jobs)
    if getattr(args,'mail_profile_reviewed_build_ids',None) is not None:forwarded.mail_profile_reviewed_build_ids=args.mail_profile_reviewed_build_ids
    return module.run(forwarded)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', default='work')
    parser.add_argument('--registry', required=True)
    parser.add_argument('--modules', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--jobs', type=int, choices=(1, 2, 3, 4), default=2)
    parser.add_argument('--mail-profile-reviewed-build-id',dest='mail_profile_reviewed_build_ids',action='append',default=None,help='Explicit compiled reviewed predecessor; source allowlist applies')
    args = parser.parse_args()
    try:
        run(args)
    except subprocess.CalledProcessError as error:
        print(error.stderr, file=__import__('sys').stderr)
        raise
