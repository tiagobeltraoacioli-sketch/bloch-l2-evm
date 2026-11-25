#!/usr/bin/env python3
"""upgrade-rpc.sh: replaces only the settled RPC of an installed host, keeps the previous one, rolls back.

Runs against a fake root (BLOCH_L2_INSTALL_ROOT) with systemctl and curl stubs on PATH. The script's two pins are
real release hashes, so the functional tests run a copy whose pins name the test files (as test_install_signature.py
does for the verifier's key); the pins of the real script are asserted separately.
"""
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / 'upgrade-rpc.sh'
INSTALL = HERE.parent / 'install.sh'
MAINNET = HERE.parent.parent
OLD_RPC, NEW_RPC, FOLLOWER = b'old settled rpc', b'new settled rpc', b'the follower'


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Pins(unittest.TestCase):
    def test_the_upgrade_and_the_installer_name_the_same_release(self):
        pin = re.search(r'(?m)^RELEASE_SHA256SUMS_SHA256=([0-9a-f]{64})$', SCRIPT.read_text()).group(1)
        self.assertEqual(pin, re.search(r'(?m)^RELEASE_SHA256SUMS_SHA256=([0-9a-f]{64})$', INSTALL.read_text()).group(1))
        self.assertEqual(pin, '52537d0eeafd01c04c92994a412a1897efc2bc58e3c3f80ba36d1769e4278903')
        pins = (MAINNET / 'GO-LIVE-PINS.sha256').read_text()
        self.assertIn(f'{pin}  artifacts/SHA256SUMS\n', pins)

    def test_the_previous_binary_is_the_launch_release_settled_rpc(self):
        text = SCRIPT.read_text()
        self.assertRegex(text, r'(?m)^PREVIOUS_RPC_SHA256=53e88565c2a322f369c5f07d01fa00b11e1ef56fdb7b58c9e7af88c685eabb0d$')
        launch = (MAINNET / 'testdata/release-906336fd/SHA256SUMS').read_text()
        self.assertIn('53e88565c2a322f369c5f07d01fa00b11e1ef56fdb7b58c9e7af88c685eabb0d  bloch-l2-settled-rpc\n', launch)

    def test_the_signature_check_names_the_release(self):
        self.assertIn('--expect-sha256 "$RELEASE_SHA256SUMS_SHA256"', SCRIPT.read_text())


@unittest.skipUnless(shutil.which('sha256sum'), 'sha256sum not installed')
class Upgrade(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.root = t / 'root'
        self.opt = self.root / 'opt/bloch/l2-mainnet'
        self.opt.mkdir(parents=True)
        (self.opt / 'bloch-l2-native-follower').write_bytes(FOLLOWER)
        (self.opt / 'bloch-l2-settled-rpc').write_bytes(OLD_RPC)
        self.old_sums = f'{sha(FOLLOWER)}  bloch-l2-native-follower\n{sha(OLD_RPC)}  bloch-l2-settled-rpc\n'
        (self.opt / 'SHA256SUMS').write_text(self.old_sums)
        self.art = t / 'artifacts'
        self.art.mkdir()
        (self.art / 'bloch-l2-native-follower').write_bytes(FOLLOWER)
        (self.art / 'bloch-l2-settled-rpc').write_bytes(NEW_RPC)
        (self.art / 'release.json').write_text(json.dumps({'release': 'bloch-l2-test', 'chain_id': 700770}))
        self.new_sums = f'{sha(FOLLOWER)}  bloch-l2-native-follower\n{sha(NEW_RPC)}  bloch-l2-settled-rpc\n'
        (self.art / 'SHA256SUMS').write_text(self.new_sums)
        # A copy of the kit whose "previous settled RPC" pin names the test file.
        kit = t / 'kit/mainnet'
        (kit / 'follower-rpc').mkdir(parents=True)
        text = SCRIPT.read_text()
        self.assertEqual(text.count('PREVIOUS_RPC_SHA256=53e88565c2a322f369c5f07d01fa00b11e1ef56fdb7b58c9e7af88c685eabb0d'), 1)
        text = text.replace('PREVIOUS_RPC_SHA256=53e88565c2a322f369c5f07d01fa00b11e1ef56fdb7b58c9e7af88c685eabb0d',
                            f'PREVIOUS_RPC_SHA256={sha(OLD_RPC)}')
        self.script = kit / 'follower-rpc/upgrade-rpc.sh'
        self.script.write_text(text)
        shutil.copy(MAINNET / 'verify_release_signature.py', kit / 'verify_release_signature.py')
        # Stubs: systemctl records its calls; curl answers the chain id only while the "running" binary is healthy.
        self.bin = t / 'bin'
        self.bin.mkdir()
        self.calls = t / 'systemctl.calls'
        self.healthy = t / 'healthy-binaries'
        self.healthy.write_text(f'{sha(OLD_RPC)}\n{sha(NEW_RPC)}\n')
        self.stub('systemctl', f'#!/bin/bash\necho "$*" >> {self.calls}\n')
        self.stub('curl', '#!/bin/bash\n'
                  f'h=$(sha256sum {self.opt}/bloch-l2-settled-rpc | cut -d" " -f1)\n'
                  f'grep -q "$h" {self.healthy} && echo \'{{"jsonrpc":"2.0","id":1,"result":"0xab162"}}\'\n')

    def tearDown(self):
        self.tmp.cleanup()

    def stub(self, name, body):
        path = self.bin / name
        path.write_text(body)
        path.chmod(path.stat().st_mode | stat.S_IEXEC)

    def run_script(self, *args):
        env = dict(os.environ, BLOCH_L2_INSTALL_ROOT=str(self.root), PATH=f'{self.bin}:{os.environ["PATH"]}',
                   BLOCH_L2_UPGRADE_WAIT_SECONDS='2')
        return subprocess.run(['bash', str(self.script), *args], capture_output=True, text=True, env=env)

    def upgrade(self, *extra):
        return self.run_script('--artifacts', str(self.art), '--allow-unsigned', *extra)

    def installed(self):
        return (self.opt / 'bloch-l2-settled-rpc').read_bytes()

    def test_an_unsigned_release_is_refused_and_nothing_changes(self):
        done = self.run_script('--artifacts', str(self.art))
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn('release signature check failed', done.stderr)
        self.assertEqual(self.installed(), OLD_RPC)
        self.assertFalse(self.calls.exists())
        self.assertFalse((self.opt / 'previous').exists())

    def test_the_upgrade_swaps_only_the_rpc_keeps_the_previous_one_and_restarts_once(self):
        done = self.upgrade()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn('WARNING: --allow-unsigned', done.stderr)
        self.assertEqual(self.installed(), NEW_RPC)
        self.assertEqual((self.opt / 'bloch-l2-native-follower').read_bytes(), FOLLOWER)
        self.assertEqual((self.opt / 'SHA256SUMS').read_text(), self.new_sums)
        self.assertEqual((self.opt / 'previous/bloch-l2-settled-rpc').read_bytes(), OLD_RPC)
        self.assertEqual((self.opt / 'previous/SHA256SUMS').read_text(), self.old_sums)
        self.assertEqual(stat.S_IMODE((self.opt / 'bloch-l2-settled-rpc').stat().st_mode), 0o755)
        self.assertEqual(self.calls.read_text(), 'restart bloch-l2-mainnet-rpc\n')
        self.assertFalse((self.opt / '.bloch-l2-settled-rpc.new').exists())

    def test_a_second_run_changes_nothing_and_does_not_restart(self):
        self.assertEqual(self.upgrade().returncode, 0)
        self.calls.unlink()
        done = self.upgrade()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn('already upgraded', done.stdout)
        self.assertFalse(self.calls.exists())
        self.assertEqual((self.opt / 'previous/bloch-l2-settled-rpc').read_bytes(), OLD_RPC)

    def test_a_dry_run_changes_nothing(self):
        done = self.upgrade('--dry-run')
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn('dry run: nothing was changed', done.stdout)
        self.assertNotIn('upgraded:', done.stdout)
        self.assertEqual(self.installed(), OLD_RPC)
        self.assertFalse(self.calls.exists())
        self.assertFalse((self.opt / 'previous').exists())

    def test_another_installed_rpc_is_refused(self):
        (self.opt / 'bloch-l2-settled-rpc').write_bytes(b'some other build')
        done = self.upgrade()
        self.assertEqual(done.returncode, 1)
        self.assertIn('is neither the previous release', done.stderr)
        self.assertEqual(self.installed(), b'some other build')
        self.assertFalse(self.calls.exists())

    def test_a_release_with_another_follower_is_refused(self):
        (self.art / 'bloch-l2-native-follower').write_bytes(b'another follower')
        (self.art / 'SHA256SUMS').write_text(f'{sha(b"another follower")}  bloch-l2-native-follower\n{sha(NEW_RPC)}  bloch-l2-settled-rpc\n')
        done = self.upgrade()
        self.assertEqual(done.returncode, 1)
        self.assertIn('replaces the settled RPC only', done.stderr)
        self.assertEqual(self.installed(), OLD_RPC)

    def test_a_release_file_that_does_not_match_its_sums_is_refused(self):
        (self.art / 'bloch-l2-settled-rpc').write_bytes(b'tampered')
        done = self.upgrade()
        self.assertEqual(done.returncode, 1)
        self.assertIn('do not match its SHA256SUMS', done.stderr)
        self.assertEqual(self.installed(), OLD_RPC)

    def test_a_new_binary_that_does_not_answer_is_rolled_back(self):
        self.healthy.write_text(f'{sha(OLD_RPC)}\n')  # the new binary never answers
        done = self.upgrade()
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn('ROLLED BACK', done.stderr)
        self.assertEqual(self.installed(), OLD_RPC)
        self.assertEqual((self.opt / 'SHA256SUMS').read_text(), self.old_sums)
        self.assertEqual(self.calls.read_text(), 'restart bloch-l2-mainnet-rpc\n' * 2)

    def test_rollback_puts_the_previous_files_back(self):
        self.assertEqual(self.upgrade().returncode, 0)
        done = self.run_script('--rollback')
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.installed(), OLD_RPC)
        self.assertEqual((self.opt / 'SHA256SUMS').read_text(), self.old_sums)
        self.assertEqual(self.calls.read_text(), 'restart bloch-l2-mainnet-rpc\n' * 2)

    def test_rollback_without_a_kept_binary_is_refused(self):
        done = self.run_script('--rollback')
        self.assertEqual(done.returncode, 1)
        self.assertIn('nothing to roll back to', done.stderr)
        self.assertFalse(self.calls.exists())

    def test_a_host_without_an_installation_is_refused(self):
        shutil.rmtree(self.opt)
        done = self.upgrade()
        self.assertEqual(done.returncode, 1)
        self.assertIn('is not an installed follower/RPC host', done.stderr)


if __name__ == '__main__':
    unittest.main()
