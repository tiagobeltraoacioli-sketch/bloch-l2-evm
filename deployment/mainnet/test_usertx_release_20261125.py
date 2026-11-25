"""Release `bloch-l2-2026-11-25-usertx-native-906336fd`: the launch release with a settled RPC that can serve user
transactions, and every kit pin that names it.

Build commit d566b82 (main b17b3ae plus the port of fce8ee2: spool files are written 0640, so the settler reads them
through the read group; agent 312, F312-5), native 906336fd, the same lock. Built on 2026-11-25 from fresh clones at
the reference WORK path on the two build hosts and assembled on each independently; both folders are byte-identical.
No Rust source differs between the launch commit 3d35a0f and b17b3ae, and the follower and the producer came out
byte-identical to the launch release: only the settled RPC moved. The metadata files (BUILD-INFO, build.json,
release.json, SHA256SUMS: the signing target) are kept in testdata/release-usertx-20261125/.
"""
import hashlib
import importlib.util
import json
import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REL = HERE / 'testdata' / 'release-usertx-20261125'
LAUNCH = HERE / 'testdata' / 'release-906336fd'
L2_COMMIT = 'd566b826c9248ceca2b5efb72adc87212911a16d'
NATIVE = '906336fd35f157dac380523b59dee8a5a325175a'
FLEET = '0067547f1cd8f740fa1b814361526a80be178885'
LOCK = 'ab7b3a0901f142d5e2a3905c68cf97eb69eb5cc968407621e55f21f14668cafa'
GENESIS = '632e45ae778da371a88dc1ae430193aa77eabb67a11de18e84fea7d20d11f468'
TARGET = '52537d0eeafd01c04c92994a412a1897efc2bc58e3c3f80ba36d1769e4278903'
RPC = 'e6c239fff09c550443b51f35f2a4feee2e54a99edf757ada0ed48804d185b2a4'
LAUNCH_RPC = '53e88565c2a322f369c5f07d01fa00b11e1ef56fdb7b58c9e7af88c685eabb0d'
LAUNCH_TARGET = '4039f26a10cb7203ad1d54a3512217f501371bf0c692157c39424f3037edf0cb'


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def sums(directory):
    return dict(reversed(line.split('  ', 1)) for line in (directory / 'SHA256SUMS').read_text().splitlines())


def text(rel):
    return (HERE / rel).read_text()


class TheRelease(unittest.TestCase):
    def setUp(self):
        self.build = json.loads((REL / 'build.json').read_text())
        self.release = json.loads((REL / 'release.json').read_text())
        self.sums = sums(REL)

    def test_the_signing_target(self):
        self.assertEqual(sha(REL / 'SHA256SUMS'), TARGET)
        for name in ('BUILD-INFO', 'build.json', 'release.json'):
            self.assertEqual(self.sums[name], sha(REL / name), name)
        self.assertEqual(set(self.sums), set(sums(LAUNCH)))
        self.assertEqual(self.sums['settlement-recovery.native-906336fd.Cargo.lock'],
                         sha(HERE / 'follower-rpc' / 'settlement-recovery.native-906336fd.Cargo.lock'))

    def test_build_json_is_the_same_build_recipe_at_the_new_commit(self):
        b, launch = self.build, json.loads((LAUNCH / 'build.json').read_text())
        self.assertEqual(b['l2_commit'], L2_COMMIT)
        self.assertEqual(b['l2_tracked_changes'], 0)
        self.assertTrue(b['native'].startswith(NATIVE + ' '))
        self.assertEqual(b['settlement_recovery_lock_sha256'], LOCK)
        self.assertEqual(b['l2_genesis'], launch['l2_genesis'])
        self.assertEqual(b['l2_genesis']['hash'], GENESIS)
        # Everything but the commit and the settled RPC hash is the launch build's: same native, gates, toolchain,
        # Reth snapshot and patch.
        for key in set(b) | set(launch):
            if key not in ('l2_commit', 'sha256'):
                self.assertEqual(b.get(key), launch.get(key), key)
        for name, digest in b['sha256'].items():
            self.assertEqual(self.sums[name], digest, name)

    def test_only_the_settled_rpc_moved(self):
        launch = sums(LAUNCH)
        self.assertEqual(self.sums['bloch-l2-settled-rpc'], RPC)
        self.assertEqual(launch['bloch-l2-settled-rpc'], LAUNCH_RPC)
        for name in ('bloch-l2-native-follower', 'bloch-l2-produce-dev', 'sequencer_mainnet.py',
                     'settlement-recovery.native-906336fd.Cargo.lock'):
            self.assertEqual(self.sums[name], launch[name], name)

    def test_release_json_names_the_release_and_the_fleet(self):
        r = self.release
        self.assertEqual(r['release'], 'bloch-l2-2026-11-25-usertx-native-906336fd')
        self.assertEqual((r['l2_commit'], r['native_commit'], r['chain_id']), (L2_COMMIT, NATIVE, 700770))
        self.assertEqual(r['compatible_l1_fleet'], [NATIVE, FLEET])
        self.assertEqual(r['binaries'], self.build['sha256'])
        self.assertFalse(r['signed'])

    def test_build_info_agrees(self):
        info = dict(line.split('=', 1) for line in (REL / 'BUILD-INFO').read_text().splitlines())
        self.assertEqual(info['l2_commit'], L2_COMMIT)
        self.assertEqual(info['native_commit'], NATIVE)
        self.assertEqual(info['bloch-l2-settled-rpc_sha256'], RPC)
        self.assertEqual(info['build_hosts'], '45.77.142.123,136.244.93.186')
        self.assertEqual(info['signed'], 'false')


class EveryPinNamesTheRelease(unittest.TestCase):
    def test_the_installer_the_upgrade_and_the_pin_lists(self):
        self.assertRegex(text('follower-rpc/install.sh'), rf'(?m)^RELEASE_SHA256SUMS_SHA256={TARGET}$')
        self.assertRegex(text('follower-rpc/upgrade-rpc.sh'), rf'(?m)^RELEASE_SHA256SUMS_SHA256={TARGET}$')
        self.assertRegex(text('follower-rpc/upgrade-rpc.sh'), rf'(?m)^PREVIOUS_RPC_SHA256={LAUNCH_RPC}$')
        pins = text('GO-LIVE-PINS.sha256')
        for line in (f'{RPC}  artifacts/bloch-l2-settled-rpc', f'{TARGET}  artifacts/SHA256SUMS',
                     f'{sha(REL / "build.json")}  artifacts/build.json'):
            self.assertIn(line + '\n', pins)
        self.assertIn(f'{RPC}  bloch-l2-settled-rpc\n', text('replica/PINS.sha256'))

    def test_no_installer_or_pin_list_still_accepts_the_launch_rpc_as_current(self):
        for rel in ('GO-LIVE-PINS.sha256', 'replica/PINS.sha256', 'follower-rpc/install.sh'):
            t = text(rel)
            self.assertNotIn(LAUNCH_RPC, t, rel)
            self.assertNotIn(f'RELEASE_SHA256SUMS_SHA256={LAUNCH_TARGET}', t, rel)
        self.assertNotIn(f'{LAUNCH_TARGET}  artifacts/SHA256SUMS', text('GO-LIVE-PINS.sha256'))

    def test_the_monitor_expects_the_new_rpc_beside_the_launch_follower_and_producer(self):
        spec = importlib.util.spec_from_file_location('l2_monitor_usertx_test', HERE / 'l2_monitor.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        want = sums(REL)
        for name in ('bloch-l2-native-follower', 'bloch-l2-produce-dev', 'bloch-l2-settled-rpc', 'sequencer_mainnet.py'):
            self.assertEqual(m.V2_SHA256[name], want[name], name)

    def test_the_spool_mode_fix_is_in_the_source_of_the_release(self):
        src = (HERE.parents[1] / 'integrations/reth-execution/src/bin/bloch-l2-settled-rpc.rs').read_text()
        self.assertEqual(len(re.findall(r'from_mode\(0o640\)', src)), 1)
        self.assertNotIn('from_mode(0o600)', src[src.index('fn write_spool_file'):src.index('fn evict_spool')])


if __name__ == '__main__':
    unittest.main()
