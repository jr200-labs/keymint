"""Shared BuildKit seed operations for image and workspace checks."""
import json
import subprocess


def seed_inputs_match(revision, inputs):
    return subprocess.run(['git', 'diff', '--quiet', revision, 'HEAD', '--', *inputs]).returncode == 0


def bake_target(builder, targets, name, read_paths, metadata_file=None):
    command = ['docker', 'buildx', 'bake', '--builder', builder, '--progress=plain']
    if metadata_file is not None:
        command.extend(['--metadata-file', str(metadata_file)])
    for path in read_paths:
        command.extend(['--allow', f'fs.read={path}'])
    return subprocess.run([*command, '-f', '-', name], text=True,
                          input=json.dumps({'target': targets}))


def probe_seed(bake, write):
    result = bake('seed')
    if write:
        result.check_returncode()
    return result.returncode == 0


def build_with_seed(bake, name, write=False):
    result = bake(name)
    if result.returncode and not write and not probe_seed(bake, write=False):
        # A reader may fall back only if the base disappeared during the build.
        return False
    result.check_returncode()
    return True
