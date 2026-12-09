"""Validate native smoke inputs without converting missing prerequisites to passes."""
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import sys
import tomllib

from .io import digest, require

REGISTRY = Path(__file__).resolve().parents[2] / 'crates/se-harness-registry/src/registry.json'
ROWS = json.loads(REGISTRY.read_text(encoding='utf-8'))
DRIVERS = {row['driver']: row['id'] for row in ROWS}
# Inputs written before the Grapt rename still name its legacy driver and config table.
DRIVERS['secode-native'] = 'grapt'
LEGACY_IDS = {row['id']: row['legacy'][0] for row in ROWS if 'legacy' in row}
RESULTS = ('PASS', 'FAIL', 'ABSENT', 'SKIPPED', 'UNREADABLE', 'NOT RUN')


class Unavailable(RuntimeError):
    def __init__(self, state, reason):
        super().__init__(reason)
        self.state = state


def name(value):
    return isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', value)


def environment_names(values):
    require(isinstance(values, list) and len(values) <= 128, 'Environment names must be a bounded list')
    for value in values:
        require(isinstance(value, str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}', value),
                'Invalid environment variable name')
        require(value.upper() != 'SE_SESSION' and not value.upper().startswith(('STATEENGINE_', 'GRAPT_', 'SECODE_')),
                'Environment name carries runtime or machine authority')


def plain_file(value, label):
    path = Path(value)
    require(path.is_absolute() and not path.is_symlink(), label + ' must be an absolute plain file')
    if not path.exists():
        raise Unavailable('ABSENT', label + ' is absent')
    require(path.is_file(), label + ' is not a file')
    return path


def home_path(value):
    require(isinstance(value, str) and value and '\0' not in value,
            'Native home bindings must be nonempty relative paths')
    path, windows = Path(value), PureWindowsPath(value)
    # A Windows root without a drive, or a drive without a root, is not
    # absolute but still replaces part of the private home when joined.
    require(not path.anchor and not windows.anchor
            and '..' not in path.parts and '..' not in windows.parts
            and all(':' not in part and part == part.rstrip(' .') for part in windows.parts),
            'Native home bindings must remain inside the private fixture')
    return path


def preflight(entry):
    if entry.get('skip'):
        require(isinstance(entry['skip'], str), 'A skip requires a reason')
        raise Unavailable('SKIPPED', entry['skip'])
    if entry.get('driver') not in DRIVERS:
        raise Unavailable('SKIPPED', 'Selected adapter driver has no smoke implementation')
    settings = entry.get('platforms', {}).get(sys.platform)
    if settings is None:
        raise Unavailable('ABSENT', 'No native inputs for this platform')
    require(isinstance(settings, dict), 'Native settings must be an object')
    if settings.get('absent'):
        require(isinstance(settings['absent'], str), 'Absent native inputs require a reason')
        raise Unavailable('ABSENT', settings['absent'])
    settings = {**settings, 'provider': DRIVERS[entry['driver']]}
    seconds = settings.get('task_seconds', 240)
    require(type(seconds) is int and 1 <= seconds <= 1800, 'Task deadline must be 1..1800 seconds')
    names, required, homes = (settings.get(key, default) for key, default in
                              [('environment', []), ('required_environment', []), ('home_environment', {})])
    environment_names(names)
    environment_names(required)
    require(isinstance(homes, dict), 'Native private home bindings must be an object')
    environment_names(list(homes))
    for value in homes.values():
        home_path(value)
    require(set(required).issubset(names), 'Required credentials must be explicitly inherited by name')
    missing = [key for key in required if not os.environ.get(key)]
    if missing:
        raise Unavailable('ABSENT', 'Missing required native environment: ' + ', '.join(missing))
    configuration = settings.get('configuration', {})
    path = plain_file(configuration.get('path', ''), 'Selected configuration')
    require(path.stat().st_size <= 1024 * 1024, 'Selected configuration exceeds one MiB')
    require(digest(path) == configuration.get('sha256'), 'Selected configuration digest differs')
    value = tomllib.loads(path.read_text(encoding='utf-8'))
    provider = settings['provider']
    providers = value.get('providers', {})
    selected = providers.get(provider) or providers.get(LEGACY_IDS.get(provider), {})
    if provider == 'acp':
        require(name(settings.get('harness')), 'Saved harness name is invalid')
        descriptor = value.get('harnesses', {}).get(settings['harness'])
        require(isinstance(descriptor, dict) and descriptor.get('driver') == entry['driver'],
                'Selected descriptor does not use the expected adapter driver')
    else:
        descriptor = selected
    expected = settings.get('permission_profile')
    require(isinstance(expected, dict) and set(expected) == {'name', 'sandbox', 'approval', 'network', 'bypass'},
            'An explicit native launch permission profile is required')
    profile = value.get('profiles', {}).get(expected['name'], {})
    require({key: profile.get(key) for key in ('sandbox', 'approval', 'network', 'bypass')}
            == {key: expected[key] for key in ('sandbox', 'approval', 'network', 'bypass')},
            'Declared permission choice differs from the selected configuration')
    require(selected.get('profile') == expected['name'], 'Selected native launch profile differs')
    if provider == 'acp':
        require(expected['name'] in descriptor.get('permissions', {}),
                'Descriptor has no native permission mapping')
    seed_files = None
    if provider == 'grapt':
        seed = settings.get('seed_profile', {})
        root = Path(seed.get('path', ''))
        require(root.is_absolute() and not root.is_symlink() and root.is_dir()
                and str(root) == selected.get('seed_profile'), 'Selected private seed profile differs')
        seed_files = seed.get('files')
        require(isinstance(seed_files, dict)
                and set(seed_files) in ({f'{name}.jsonc', 'provider.credential', 'account-models.json'}
                                        for name in ('grapt', 'secode')),
                'Exact private seed file identities are required')
        for seed_name, expected_digest in seed_files.items():
            path = plain_file(str(root / seed_name), 'Private seed input')
            require(path.stat().st_size <= 16 * 1024**2 and digest(path) == expected_digest,
                    'Private seed input digest or size differs')
    images = settings.get('images')
    require(isinstance(images, list) and 1 <= len(images) <= 16, 'Exact native image identities are required')
    pinned = {}
    for image in images:
        image_path = plain_file(image['path'], 'Required native image')
        actual = digest(image_path)
        require(actual == image['sha256'], 'Required native image digest differs')
        pinned[str(image_path.resolve())] = actual
    executable = descriptor.get('command', provider if provider != 'acp' else '')
    resolved = executable if Path(executable).is_absolute() else shutil.which(executable)
    if not resolved:
        raise Unavailable('ABSENT', 'Selected native command is absent')
    require(str(Path(resolved).resolve()) in pinned, 'Selected command is not a pinned native image')
    version = settings.get('version_command')
    require(isinstance(version, list) and 1 <= len(version) <= 32
            and all(isinstance(arg, str) and '\0' not in arg for arg in version), 'Invalid version command')
    require(str(Path(version[0]).resolve()) in pinned and isinstance(settings.get('version_stdout'), str),
            'Native version probe is not bound to the selected image')
    if 'launch_image' in settings:
        launch_image = settings['launch_image']
        require(isinstance(launch_image, str), 'Expected provider launch image must be a path')
        launch_path = plain_file(launch_image, 'Expected provider launch image')
        require(launch_path.suffix.lower() == '.exe' and launch_path.resolve() == Path(version[0]).resolve(),
                'Expected provider launch image must match the pinned native version probe')
    if sys.platform == 'win32' and not settings.get('terminal_prefix'):
        raise Unavailable('ABSENT', 'Native Windows terminal driver is absent')
    return settings, dict(configuration_sha256=configuration['sha256'], images=pinned,
                          seed_files_sha256=seed_files,
                          environment={key: 'present-unverified' if os.environ.get(key) else 'absent'
                                       for key in names})
