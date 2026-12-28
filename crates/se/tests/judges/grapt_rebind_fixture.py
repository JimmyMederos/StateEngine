"""Launch a native contract fixture, restart it, and reconcile uncertain mail."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import base64
import json
import os
import signal
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib import request

from grapt_host_guards import Fixture
from grapt_headless_policy import launch
from grapt_external import image_hash

AUTH = 'Basic ' + base64.b64encode(b'fixture:synthetic-secret').decode('ascii')


def post(endpoint, path, body):
    data = json.dumps(body).encode()
    req = request.Request(endpoint.rstrip('/') + path, data=data,
                          headers={'Authorization': AUTH, 'Content-Type': 'application/json'},
                          method='POST')
    with request.urlopen(req, timeout=10) as response:
        return json.load(response)


def initialize_with_original_pair(policy):
    mcp = policy['mcp']['stateengine']
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
                       'params': {'protocolVersion': '2025-03-26', 'capabilities': {},
                                  'clientInfo': {'name': 'fixture', 'version': '1'}}}).encode()
    req = request.Request(mcp['url'], data=body,
                          headers={**mcp['headers'], 'Content-Type': 'application/json'},
                          method='POST')
    with request.urlopen(req, timeout=10) as response:
        return json.load(response)


def read_json(path):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def wait_value(label, fn, timeout=60):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        value = fn()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError('timed out waiting for ' + label)


def exited(pid):
    try:
        return Path(f'/proc/{pid}/stat').read_text().rsplit(') ', 1)[1].split()[0] == 'Z'
    except FileNotFoundError:
        return True


def force_with_version_switch(f, prefix, images, profile):
    version = 'c' * 40
    destination = prefix / 'versions' / version / 'bin'
    shutil.copytree(images, destination, ignore=shutil.ignore_patterns('bootstrap-*'))
    manifest_path = destination / 'release-manifest.json'
    manifest = read_json(manifest_path)
    for binary in manifest['binaries'].values():
        binary['source_commit'] = version
    manifest_path.write_text(json.dumps(manifest))
    # The original CLI has already served once. Its next version response
    # completes preflight using the old pins and switches the active pointer.
    (images / 'switch-active-on-version').write_text(version)
    before = read_json(profile / 'fixture-state.json')['input']['id']
    result = f.ok('--project', f.project, '--key', 'force-preflight-image-pair',
                  'launch', f.agent, '--detach', '--force', '--task', 'New fixture task.')
    assert result['takeover'], result
    assert (prefix / 'current').readlink() == Path('versions') / version
    observed = read_json(profile / 'fixture-state.json')['input']
    assert observed['id'] != before and Path(observed['image']) == images / 'secode', observed
    registration = read_json(profile / 'fixture-registration.json')
    service_executable = (Path('/proc') / str(registration['pid']) / 'exe').resolve(strict=True)
    assert service_executable == images / 'secode-server', registration


def shutdown_before_ready(f, images):
    (images / 'hold-ready').touch()

    def recorded_service():
        pid = read_json(images / 'waiting-pid')
        for path in (f.home / 'secode').glob('*.json'):
            service = (read_json(path) or {}).get('service') or {}
            checkpoint = service.get('checkpoint', {})
            if pid and checkpoint.get('kind') == 'process':
                assert checkpoint['value']['root']['pid'] == pid
                return pid
        return None

    # Before client exec, owner IPC must withhold admission because caller
    # ancestry is not yet provable. Use the foreground host's local drain.
    f.close()
    command = [str(f.se), '--home', str(f.home), 'up', '--foreground', '--json']
    with (f.root / 'foreground.log').open('wb') as log:
        host = subprocess.Popen(command, cwd=f.repo, env=f.env, stdin=subprocess.DEVNULL,
                                stdout=log, stderr=log)
    endpoint = f.home / 'endpoint.json'
    try:
        wait_value('foreground host', lambda: endpoint.exists(), timeout=30)
        assert f.ok('status')['runtime']['process']['pid'] == host.pid
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(launch, f, images)
            pid = wait_value('live service checkpoint', recorded_service, timeout=20)
            assert not pending.done() and not exited(pid)
            assert not list((f.home / 'secode-profiles').glob('*/profile/serve-ready.json'))
            actual = Path(f'/proc/{host.pid}/cmdline').read_bytes().split(b'\0')[:-1]
            assert actual == [os.fsencode(arg) for arg in command]
            started = time.monotonic()
            host.send_signal(signal.SIGINT)
            status = host.wait(timeout=75)
            elapsed = time.monotonic() - started
            refused = pending.result(timeout=5)
            assert elapsed < 15, ('shutdown waited for launch readiness', elapsed)
            assert status == 0, (f.root / 'foreground.log').read_text()
            assert refused.returncode != 0 and b'commit-outcome-unknown' not in refused.stdout, refused
            assert not endpoint.exists() and exited(pid), 'service survived host shutdown'
    finally:
        if host.poll() is None:
            f.close()
            host.wait(timeout=35)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--se', type=Path, required=True)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--versioned', action='store_true')
    parser.add_argument('--force-pair', action='store_true')
    parser.add_argument('--shutdown-before-ready', action='store_true')
    args = parser.parse_args()
    version = 'b' * 40
    prefix = args.root / 'images'
    images = prefix / 'versions' / version / 'bin' if args.versioned else prefix
    images.mkdir(parents=True)
    cli = images / 'secode'
    server = images / 'secode-server'
    shutil.copy2(args.fixture, cli)
    shutil.copy2(args.fixture, server)
    cli.chmod(0o700)
    server.chmod(0o700)
    command = cli
    if args.versioned:
        (prefix / 'current').symlink_to(Path('versions') / version)
        (prefix / 'state.json').write_text(json.dumps({
            'schema': 'secode.install.state.v1', 'current': version, 'previous': None,
        }))
        target = 'synthetic-native-target'
        (images / 'release-manifest.json').write_text(json.dumps({
            'schema': 'secode.release.package.v1', 'target': target,
            'binaries': {binary.name: {
                'bin': binary.name, 'bytes': binary.stat().st_size,
                'sha256': image_hash(binary), 'source_commit': version, 'target': target,
            } for binary in [cli, server]},
        }))
        command = prefix / 'bin' / 'secode'
        command.parent.mkdir()
        command.write_text('#!/bin/sh\nexit 99\n')
        command.chmod(0o700)
    f = Fixture(args.se, args.root / 'case', command, 'read-only', 'never')
    old_endpoint = new_endpoint = None
    old_pid = new_pid = None
    replacement_process = None
    closed = False
    original_exited = False
    try:
        if args.shutdown_before_ready:
            shutdown_before_ready(f, images)
            closed = True
            return
        launched = launch(f, images)
        assert launched.returncode == 0, (launched.stdout, launched.stderr)
        profile = wait_value('private profile', lambda: next(iter((f.home / 'secode-profiles').glob('*/profile')), None))
        old = wait_value('service registration', lambda: read_json(profile / 'fixture-registration.json'))
        policy = read_json(profile / 'host-policy.json')
        assert 'result' in initialize_with_original_pair(policy), 'original pair never worked'
        old_endpoint = old['endpoint']
        old_pid = old['pid']
        if args.force_pair:
            force_with_version_switch(f, prefix, images, profile)
            registration = read_json(profile / 'fixture-registration.json')
            new_endpoint, new_pid = registration['endpoint'], registration['pid']
            f.ok('down')
            closed = True
            return
        assert post(old_endpoint, '/fixture/uncertain', {})['armed']
        f.ok('--project', f.project, 'msg', 'send', f.agent, 'Synthetic unresolved mail.')
        state_path = profile / 'fixture-state.json'
        initial = wait_value('uncertain notice', lambda: (state if (state := read_json(state_path)) and state.get('notices') else None))
        old_notice = initial['notices'][0]
        coords = {'home': str(f.home), 'project_id': f.project, 'agent_id': f.agent}
        assert post(old_endpoint, '/fixture/restart', coords)['started']
        assert post(old_endpoint, '/fixture/exit', {})['exiting']
        wait_value('original service exit', lambda: exited(old_pid))
        original_exited = True
        replacement_process = subprocess.Popen([str(server), 'fixture-restart', '--service', str(profile)],
                                               cwd=f.repo, env=f.env, stdin=subprocess.DEVNULL,
                                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                               start_new_session=True)
        replacement = wait_value('replacement process', lambda: read_json(profile / 'fixture-replacement.json'))
        new_endpoint = replacement['endpoint']
        new_pid = replacement['pid']
        assert new_pid != old_pid
        wait_value('rebind response and 409 window', lambda: (state if (state := read_json(state_path)) and state.get('rebound') and state.get('not_ready_count', 0) > 0 else None))
        assert 'error' in initialize_with_original_pair(policy), 'old grants remained usable after rebind'
        still = read_json(state_path)
        assert len(still['notices']) == 1, 'mail was offered before the challenge became ready'
        assert post(new_endpoint, '/fixture/ready', {})['ready']
        final = wait_value('fresh notice', lambda: (state if (state := read_json(state_path)) and len(state.get('notices', [])) >= 2 else None))
        new_notice = final['notices'][1]
        assert new_notice['id'] != old_notice['id'], 'uncertain notice was replayed'
        assert new_notice['metadata']['messages'] == old_notice['metadata']['messages']
        assert post(new_endpoint, '/fixture/retry', {})['retrying']
        wait_value('same-key grants', lambda: (state if (state := read_json(state_path)) and state.get('same_grants') is True else None))
        f.close()
        closed = True
        assert read_json(state_path)['released'] is True
        assert replacement_process.poll() is None, 'seat release stopped the shared service'
    finally:
        failing = sys.exc_info()[0] is not None
        failures = []
        if not closed:
            try:
                down = f.call('down')
                if down.returncode:
                    failures.append('host cleanup reported incomplete')
            except Exception as error:
                failures.append('host cleanup failed: ' + str(error))
        profiles = list((f.home / 'secode-profiles').glob('*/profile'))
        if profiles:
            old = read_json(profiles[0] / 'fixture-registration.json') or {}
            replacement = read_json(profiles[0] / 'fixture-replacement.json') or {}
            old_endpoint = old_endpoint or old.get('endpoint')
            new_endpoint = new_endpoint or replacement.get('endpoint')
            old_pid = old_pid or old.get('pid')
            new_pid = new_pid or replacement.get('pid')
        # The fixture owns itself and exits cooperatively; never signal by name.
        for endpoint in (new_endpoint, None if original_exited else old_endpoint):
            if endpoint:
                try:
                    post(endpoint, '/fixture/exit', {})
                except Exception as error:
                    print('fixture exit request did not complete:', error, file=sys.stderr)
        if replacement_process is not None:
            try:
                replacement_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                failures.append('replacement service did not exit after its fixture request')
        for pid in (old_pid, new_pid):
            if pid:
                cmdline = Path('/proc') / str(pid) / 'cmdline'
                until = time.monotonic() + 5
                while True:
                    try:
                        command = cmdline.read_bytes()
                    except FileNotFoundError:
                        break
                    if str(args.root).encode() not in command:
                        break
                    if time.monotonic() >= until:
                        failures.append('fixture process remains live: ' + str(pid))
                        break
                    time.sleep(.05)
        if failures:
            print('; '.join(failures), file=sys.stderr)
            if not failing:
                raise RuntimeError('fixture cleanup incomplete')


if __name__ == '__main__':
    main()
