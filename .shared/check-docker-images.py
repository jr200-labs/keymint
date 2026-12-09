#!/usr/bin/env python3
"""Build local production images and run optional repository-owned assertions."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import uuid

from gat_seed import bake_target, build_with_seed, probe_seed, seed_inputs_match


RUST_BAZEL_SEED_INPUTS = (
    '.bazel-checksums',
    '.bazel-release',
    '.bazel-ci-artifacts',
    '.bazelignore',
    '.bazelrc',
    '.bazelversion',
    'MODULE.bazel',
    'MODULE.bazel.lock',
    ':(glob)**/BUILD',
    ':(glob)**/BUILD.bazel',
    ':(glob)**/*.bzl',
    ':(glob)**/Cargo.toml',
    'Cargo.lock',
    'rust-toolchain',
    'rust-toolchain.toml',
    '.cargo',
    '.shared/install-ci-bazel.sh',
    '.shared/build-bazel-release.sh',
)


def read_catalog():
    catalog = Path('.github/images.yaml')
    if catalog.exists():
        return json.loads(subprocess.check_output(['yq', '-o=json', str(catalog)], text=True))
    dockerfile = 'Dockerfile' if Path('Dockerfile').is_file() else 'docker/Dockerfile'
    return {'images': [{'dockerfile': dockerfile}]}


def image_plan(data=None):
    if data is None:
        data = read_catalog()
    parallelism = data.get('ci-image-parallelism', 1)
    if type(parallelism) is not int or not 1 <= parallelism <= 8:
        raise ValueError('ci-image-parallelism must be an integer from 1 to 8')
    entries = data['images']
    if not isinstance(entries, list) or not entries:
        raise ValueError('images must be a nonempty list')
    plan = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError('each image must be an object')
        for field, default in [('dockerfile', 'Dockerfile'), ('context', '.')]:
            value = entry.get(field, default)
            if not isinstance(value, str) or not value or value.startswith('-'):
                raise ValueError(f'{field} must be a nonempty path')
        contexts = entry.get('build_contexts', '')
        if not isinstance(contexts, str):
            raise ValueError('build_contexts must be a newline-delimited string')
        if 'ci-seed-inputs' in entry:
            inputs = entry['ci-seed-inputs']
            if not isinstance(inputs, list) or not inputs or not all(isinstance(item, str) and item for item in inputs):
                raise ValueError('ci-seed-inputs must be a nonempty list of compatibility paths')
        if 'ci-seed-preset' in entry:
            if entry['ci-seed-preset'] != 'rust-bazel':
                raise ValueError('ci-seed-preset must be rust-bazel')
            inputs = (*RUST_BAZEL_SEED_INPUTS, *entry.get('ci-seed-inputs', []))
            entry = {**entry, 'ci-seed-inputs': list(dict.fromkeys(inputs))}
        if not isinstance(entry.get('ci-external', False), bool):
            raise ValueError('ci-external must be a boolean')
        if entry.get('ci-external') and 'ci-seed-inputs' in entry:
            raise ValueError('externally checked images cannot request seed preparation')
        if 'ci-revision-arg' in entry and not (
            isinstance(entry['ci-revision-arg'], str)
            and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', entry['ci-revision-arg'])
        ):
            raise ValueError('ci-revision-arg must name a Docker build argument')
        if 'ci-bazel-test-targets' in entry:
            targets = entry['ci-bazel-test-targets']
            if (not isinstance(targets, list) or not targets or any(
                not isinstance(target, str) or not re.fullmatch(r'//[A-Za-z0-9_./:+,@-]+', target)
                for target in targets
            )):
                raise ValueError('ci-bazel-test-targets must be a nonempty list of Bazel target patterns')
            if entry.get('ci-external'):
                raise ValueError('externally checked images cannot request Bazel tests')
            dockerfile = Path(entry.get('dockerfile', 'Dockerfile')).read_text()
            if not re.search(r'^ARG GAT_BAZEL_TEST_TARGETS[ \t]*$', dockerfile, re.MULTILINE):
                raise ValueError('declare ARG GAT_BAZEL_TEST_TARGETS in the Bazel builder stage')
            if entry.get('ci-bazel-clippy') and not re.search(
                r'^ARG GAT_BAZEL_CLIPPY[ \t]*$', dockerfile, re.MULTILINE
            ):
                raise ValueError('declare ARG GAT_BAZEL_CLIPPY in the Bazel builder stage')
        if 'ci-bazel-clippy' in entry and (
            not isinstance(entry['ci-bazel-clippy'], bool) or 'ci-bazel-test-targets' not in entry
        ):
            raise ValueError('ci-bazel-clippy requires ci-bazel-test-targets and must be a boolean')
        if 'ci-bazel-artifacts' in entry:
            if type(entry['ci-bazel-artifacts']) is not bool:
                raise ValueError('ci-bazel-artifacts must be a boolean')
            if entry['ci-bazel-artifacts']:
                if not entry.get('ci-bazel-test-targets') or not entry.get('ci-build-target'):
                    raise ValueError('ci-bazel-artifacts requires ci-bazel-test-targets and ci-build-target')
                if not re.search(r'^ARG GAT_BAZEL_CI_ARTIFACTS[ \t]*$', dockerfile, re.MULTILINE):
                    raise ValueError('declare ARG GAT_BAZEL_CI_ARTIFACTS in the Bazel builder stage')
                if 'ci-seed-inputs' in entry and 'ci-seeded-smoke-target' not in entry:
                    raise ValueError('seeded CI artifacts require ci-seeded-smoke-target')
        if 'ci-build-target' in entry:
            stage = entry['ci-build-target']
            if entry.get('ci-external') or not isinstance(stage, str) or not re.fullmatch(r'[a-z][a-z0-9_-]*', stage):
                raise ValueError('ci-build-target must name a Dockerfile stage for a locally checked image')
        smoke = entry.get('smoke-test')
        if smoke is not None and (
            not isinstance(smoke, list) or not smoke
            or any(not isinstance(arg, str) or not arg for arg in smoke)
        ):
            raise ValueError('smoke-test must be a nonempty argv array')
        if 'ci-seeded-smoke-target' in entry:
            stage = entry['ci-seeded-smoke-target']
            if not isinstance(stage, str) or not re.fullmatch(r'[a-z][a-z0-9_-]*', stage):
                raise ValueError('ci-seeded-smoke-target must name a Dockerfile stage')
            if not smoke or 'ci-seed-inputs' not in entry:
                raise ValueError('builder smoke requires ci-seed-inputs and a fallback smoke-test')
        plan.append(entry)
    return plan, parallelism


def build_command(entry, tag, index):
    dockerfile = entry.get('dockerfile', 'Dockerfile')
    builder = os.environ.get('GAT_DOCKER_BUILDER')
    if not builder:
        return ['docker', 'build', '--tag', tag, '--file', dockerfile]
    cache = Path(os.environ['GAT_DOCKER_CACHE_DIR'])
    cache_import = cache / 'import' / str(index)
    cache_export = cache / 'export' / str(index)
    command = ['docker', 'buildx', 'build', '--builder', builder, '--load', '--progress=plain',
               '--tag', tag, '--file', dockerfile]
    if (cache_import / 'index.json').is_file():
        command.extend(['--cache-from', f'type=local,src={cache_import}'])
    if os.environ.get('GAT_DOCKER_CACHE_EXPORT') == 'true':
        cache_export.mkdir(parents=True, exist_ok=True)
        command.extend(['--cache-to', f'type=local,dest={cache_export},mode=max,ignore-error=true'])
    return command


@contextmanager
def seed_targets(entry, revision, write):
    """Use the base tree as a separate Bake target, leaving the PR checkout intact."""
    dockerfile = Path(entry.get('dockerfile', 'Dockerfile'))
    context = Path(entry.get('context', '.'))
    if not re.fullmatch('[0-9a-f]{40}', revision):
        raise ValueError('expected a full base commit SHA')
    inputs = [str(dockerfile), str(dockerfile) + '.dockerignore', str(context / '.dockerignore'),
              '.github/images.yaml', *entry['ci-seed-inputs']]
    if not write and not seed_inputs_match(revision, inputs):
        print('Base seed unavailable or incompatible; using the ordinary image build.', flush=True)
        yield None
        return

    def target(root, stage):
        definition = {
            'context': str(root / context),
            'dockerfile': os.path.relpath(dockerfile, context),
            'target': stage,
        }
        contexts = {}
        for item in entry.get('build_contexts', '').splitlines():
            if item.strip():
                name, value = item.strip().split('=', 1)
                contexts[name] = value if '://' in value else str(root / value)
        if contexts:
            definition['contexts'] = contexts
        return definition

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp) / 'base'
        base.mkdir()
        archive = Path(tmp) / 'base.tar'
        # Archive only tracked base-revision files. A shallow clone may lack the base.
        result = subprocess.run(['git', 'archive', '-o', str(archive), revision])
        if result.returncode:
            if write:
                result.check_returncode()
            yield None
            return
        subprocess.run(['tar', '-xf', str(archive), '-C', str(base)], check=True)
        seed = target(base, 'ci-base-seed')
        read_paths = [base]
        if write:
            # Presence authorizes an uncached compile. Its value is unused.
            marker = base.parent / 'writer'
            marker.write_text('default branch seed\n')
            seed['secret'] = [{'id': 'gat_seed_writer', 'src': str(marker)}]
            read_paths.append(marker)
        yield {'seed': seed, 'image': target(Path.cwd(), 'ci-seeded-image')}, read_paths, target


def seed_build(entry, tag, builder, revision, write):
    with seed_targets(entry, revision, write) as prepared:
        if prepared is None:
            return False
        definitions, read_paths, target = prepared

        def bake(name):
            return bake_target(builder, definitions, name, read_paths)

        if not probe_seed(bake, write):
            print('No usable immutable base seed on this builder; using the ordinary image build.', flush=True)
            return False
        if write:
            print(f'Prepared immutable base seed for {revision}.', flush=True)
            return True
        image = definitions['image']
        args = image_build_args(entry)
        if args:
            image['args'] = args
        if secrets := bazel_cache_secrets():
            image['secret'] = secrets
            read_paths.extend(Path(secret['src']) for secret in secrets)
        image.setdefault('contexts', {})['gat-seed'] = 'target:seed'
        smoke_stage = entry.get('ci-seeded-smoke-target')
        if smoke_stage:
            image['output'] = ['type=cacheonly']
        else:
            image.update(tags=[tag], output=['type=docker'])
        print(f'Building from immutable base seed {revision}.', flush=True)
        started = time.monotonic()
        if smoke_stage:
            smoke = target(Path.cwd(), smoke_stage)
            smoke.setdefault('contexts', {})['gat-image'] = 'target:image'
            smoke['no-cache-filter'] = [smoke_stage]
            smoke['output'] = ['type=cacheonly']
            definitions['smoke'] = smoke
        # Bake builds the image dependency as part of the smoke target.
        if not build_with_seed(bake, 'smoke' if smoke_stage else 'image'):
            print('Base seed evicted during the build; using the ordinary image build.', flush=True)
            return False
        if smoke_stage:
            print(f"Image build and smoke test on builder: {time.monotonic() - started:.1f}s", flush=True)
        return True


def bazel_cache_secrets():
    if os.environ.get('GAT_BAZEL_REMOTE_CACHE') != 'true':
        return []
    return [
        {'id': 'gat_bazel_cache_rc', 'src': '/etc/bazel-cache/remote.bazelrc'},
        {'id': 'gat_bazel_cache_ca', 'src': '/etc/bazel-cache/ca.crt'},
    ]


def image_build_args(entry):
    args = {}
    if 'ci-revision-arg' in entry:
        args[entry['ci-revision-arg']] = checkout_revision()
    if os.environ.get('GAT_BAZEL_DISK_CACHE') == 'true':
        args['GAT_BAZEL_DISK_CACHE'] = '/var/cache/gat-bazel'
    if 'ci-bazel-test-targets' in entry:
        args['GAT_BAZEL_TEST_TARGETS'] = ' '.join(entry['ci-bazel-test-targets'])
        if entry.get('ci-bazel-clippy'):
            args['GAT_BAZEL_CLIPPY'] = '1'
    if entry.get('ci-bazel-artifacts'):
        args['GAT_BAZEL_CI_ARTIFACTS'] = '1'
    return args


def checkout_revision():
    return subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()


def verify_image(index, entry):
    if entry.get('ci-external'):
        return
    write = os.environ.get('GAT_DOCKER_SEED_MODE') == 'write'
    revision = os.environ.get('GAT_DOCKER_SEED_REVISION')
    managed = os.environ.get('GAT_DOCKER_SEED_BUILDER')
    if write:
        if 'ci-seed-inputs' in entry:
            if not managed or not revision:
                raise ValueError('seed refresh requires managed BuildKit and a base revision')
            seed_build(entry, None, managed, revision, True)
        return
    tag = f'gat-ci:{uuid.uuid4().hex}'
    command = build_command(entry, tag, index)
    if 'ci-build-target' in entry:
        command.extend(['--target', entry['ci-build-target']])
    for context in entry.get('build_contexts', '').splitlines():
        if context.strip():
            command.extend(['--build-context', context.strip()])
    for name, value in image_build_args(entry).items():
        command.extend(['--build-arg', f'{name}={value}'])
    for secret in bazel_cache_secrets():
        command.extend(['--secret', f"id={secret['id']},src={secret['src']}"])
    command.append(entry.get('context', '.'))
    builder_smoke_passed = False
    try:
        started = time.monotonic()
        seeded = managed and revision and 'ci-seed-inputs' in entry and seed_build(
            entry, tag, managed, revision, False)
        if seeded and 'ci-seeded-smoke-target' in entry:
            builder_smoke_passed = True
            return
        if not seeded:
            subprocess.run(command, check=True)
        print(f"Image {index + 1} build and load: {time.monotonic() - started:.1f}s", flush=True)
        if entry.get('smoke-test'):
            started = time.monotonic()
            subprocess.run([*entry['smoke-test'], tag], check=True)
            print(f"Image {index + 1} smoke test: {time.monotonic() - started:.1f}s", flush=True)
    finally:
        if not builder_smoke_passed:
            subprocess.run(['docker', 'image', 'rm', tag], check=False)


def verify_images(entries, parallelism):
    if parallelism == 1:
        for index, entry in enumerate(entries):
            verify_image(index, entry)
        return

    with ThreadPoolExecutor(max_workers=parallelism) as workers:
        checks = [workers.submit(verify_image, index, entry) for index, entry in enumerate(entries)]
        for check in checks:
            check.result()


def main():
    data = read_catalog()
    entries, parallelism = image_plan(data)
    preparing_seed = os.environ.get('GAT_DOCKER_SEED_MODE') == 'write'
    field = 'ci-workspace-seed-check' if preparing_seed else 'ci-workspace-check'
    if field not in data:
        verify_images(entries, parallelism)
        return
    command = data[field]
    if not isinstance(command, list) or not command or not all(isinstance(arg, str) and arg for arg in command):
        raise ValueError(f'{field} must be a nonempty argv array')
    with ThreadPoolExecutor(max_workers=1) as pool:
        workspace = pool.submit(subprocess.run, command, check=True)
        verify_images(entries, parallelism)
        workspace.result()


if __name__ == '__main__':
    main()
