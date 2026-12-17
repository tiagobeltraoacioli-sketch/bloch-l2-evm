#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests of replica_refresh.py. No network beyond loopback, no systemd, no root, no real binary is run.

  python3 -I tests/test_refresh.py

The producer, systemctl and the settled RPC are fakes. The fake RPC answers from the file the fake producer left in
whatever directory is REPLICA/canonical at that moment, and only while the fake unit is "running".
"""
import hashlib
import http.server
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parent
spec = importlib.util.spec_from_file_location('replica_refresh', KIT / 'replica_refresh.py')
refresh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(refresh)
GENESIS = refresh.L2_GENESIS
REAL_SLEEP = time.sleep


def inode(path):
    """Follows one directory through renames. Only compared while nothing is removed in between."""
    return os.lstat(path).st_ino


def hx(tag, n=0):
    return hashlib.sha256(f'{tag}{n}'.encode()).hexdigest()


def block(n, tag='h'):
    return {'number': n, 'hash': hx(tag, n), 'state_root': hx('s', n), 'withdrawal_root': hx('w'), 'withdrawal_count': 0}


def report(*blocks, genesis=GENESIS):
    return {'genesis': genesis, 'native_blocks': 10, 'settled': len(blocks), 'head': blocks[-1]['hash'] if blocks else None,
            'blocks': list(blocks)}


def chain(n, tag='h'):
    return report(*[block(i, tag) for i in range(1, n + 1)])


def settlement(n, tag='h', **over):
    s = {'l2_number': n, 'l2_hash': hx(tag, n), 'l2_state_root': hx('s', n), 'withdrawals': {'root': hx('w'), 'count': 0}}
    s.update(over)
    return s


def status(tip='t1', settlements=(), **over):
    doc = {'schema': refresh.SCHEMA, 'network': refresh.NETWORK, 'chain_id': refresh.CHAIN_ID, 'production_finality': False,
           'l2_genesis': {'hash': GENESIS, 'finalized': True}, 'verified_tip': tip, 'written_at_unix': int(time.time()),
           'finalized_settlements': list(settlements)}
    doc.update(over)
    return doc


class Rpc(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        t = self.server.test
        request = json.loads(self.rfile.read(int(self.headers['content-length'])))
        result = None
        held = t.replica / 'canonical/fake-chain.json'
        if not (t.fake / 'running').exists() or not held.exists():
            self.send_error(503)
            return
        blocks = json.loads(held.read_text())['blocks']
        if request['method'] == 'eth_chainId':
            result = hex(refresh.CHAIN_ID)
        elif request['method'] == 'eth_getBlockByNumber':
            tag = request['params'][0]
            n = len(blocks) if tag == 'latest' else int(tag, 16)
            if 1 <= n <= len(blocks):
                b = blocks[n - 1]
                lie = (t.fake / 'rpc-lies').exists() and tag == 'latest'
                result = {'number': hex(n), 'hash': '0x' + (hx('lie') if lie else b['hash']), 'stateRoot': '0x' + b['state_root']}
            elif n == 0:
                result = {'number': '0x0', 'hash': '0x' + GENESIS, 'stateRoot': '0x' + hx('genesis-state')}
        body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': result}).encode()
        self.send_response(200)
        self.send_header('content-length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Case(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='replica-b-refresh-'))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.replica, self.follower, self.fake = self.root / 'replica', self.root / 'follower', self.root / 'fake'
        for d in (self.replica / 'refresh', self.follower / 'native', self.fake):
            d.mkdir(parents=True)
        self.work = self.replica / 'refresh'
        self.fixture = self.fake / 'fixture.json'
        os.environ['REFRESH_FAKE_PRODUCE'] = str(self.fixture)
        os.environ['REFRESH_FAKE_DIR'] = str(self.fake)
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Rpc)
        self.server.test = self
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.manual(chain(2))  # the database an operator swapped in by hand
        (self.fake / 'running').touch()

    def manual(self, rep, name='canonical'):
        d = self.replica / name
        (d / 'db').mkdir(parents=True)
        (d / 'fake-chain.json').write_text(json.dumps(rep))
        return d

    def run_stage(self, stage, *extra):
        args = [stage, '--replica-dir', str(self.replica), '--follower-dir', str(self.follower),
                '--produce', str(HERE / 'fake_produce.py'), '--systemctl', str(HERE / 'fake_systemctl.py'),
                '--rpc-url', f'http://127.0.0.1:{self.server.server_address[1]}', '--wait', '6', *extra]
        refresh.time.sleep = lambda _: None
        try:
            return refresh.main(args)
        finally:
            refresh.time.sleep = REAL_SLEEP

    def build(self, st, rep=None, *extra, **fixture):
        self.fixture.write_text(json.dumps({'report': rep if rep is not None else chain(2), **fixture}))
        if st is not None:
            (self.follower / 'status.json').write_text(json.dumps(st))
        return self.run_stage('build', *extra)

    def swap(self):
        return self.run_stage('swap')

    def tick(self, st, rep=None):
        """One timer tick: the build stage, then the swap stage if the build succeeded (OnSuccess=)."""
        code = self.build(st, rep)
        return code if code else self.swap()

    def calls(self):
        path = self.fake / 'calls'
        return path.read_text().split() if path.exists() else []

    def names(self):
        return sorted(p.name for p in self.replica.iterdir())

    def served(self):
        return json.loads((self.replica / 'canonical/fake-chain.json').read_text())['settled']

    def marker(self, name):
        path = self.work / name
        return json.loads(path.read_text()) if path.exists() else None

    def rpc_head(self):
        return refresh.served_block(f'http://127.0.0.1:{self.server.server_address[1]}', 'latest')


class Build(Case):
    def untouched(self):
        self.assertEqual(self.names(), ['canonical', 'refresh'])
        self.assertIsNone(self.marker('ready'))
        self.assertEqual(self.calls(), [])

    def test_waits_without_status(self):
        self.assertEqual(self.build(None), 0)
        self.untouched()

    def test_waits_until_genesis_final(self):
        st = status()
        st['l2_genesis']['finalized'] = False
        self.assertEqual(self.build(st), 0)
        self.untouched()

    def test_waits_on_stale_status(self):
        self.assertEqual(self.build(status(written_at_unix=int(time.time()) - 7200)), 0)
        self.untouched()

    def test_wrong_network_halts(self):
        self.assertEqual(self.build(status(network='00' * 32)), 3)
        self.untouched()

    def test_wrong_status_genesis_halts(self):
        st = status()
        st['l2_genesis']['hash'] = 'ff' * 32
        self.assertEqual(self.build(st), 3)
        self.untouched()

    def test_claimed_production_finality_halts(self):
        self.assertEqual(self.build(status(production_finality=True)), 3)
        self.untouched()

    def test_torn_status_halts(self):
        (self.follower / 'status.json').write_text('{"schema": "bloch')
        self.assertEqual(self.build(None), 3)
        self.untouched()

    def test_first_run_leaves_a_candidate_and_does_not_touch_the_served_database(self):
        before = inode(self.replica / 'canonical')
        self.assertEqual(self.build(status(settlements=[settlement(1), settlement(2)])), 0)
        self.assertEqual(self.names(), ['canonical', 'canonical.auto-next', 'refresh'])
        self.assertEqual(inode(self.replica / 'canonical'), before)
        ready = self.marker('ready')
        self.assertEqual(ready['head'], {'number': 2, 'hash': hx('h', 2), 'state_root': hx('s', 2)})
        self.assertEqual(ready['id'], refresh.ident(self.replica / 'canonical.auto-next'))
        self.assertRegex(ready['id'], '^[0-9a-f]{32}$')
        self.assertEqual(ready['chain'], {'1': hx('h', 1), '2': hx('h', 2)})
        self.assertEqual(self.calls(), [])  # the build stage never talks to systemd

    def test_same_tip_with_a_waiting_candidate_skips_the_rebuild(self):
        self.build(status())
        first = refresh.ident(self.replica / 'canonical.auto-next')
        self.assertEqual(self.build(status(), fail=True), 0)  # a rebuild would fail
        self.assertEqual(refresh.ident(self.replica / 'canonical.auto-next'), first)

    def test_new_tip_replaces_a_waiting_candidate(self):
        self.build(status())
        self.assertEqual(self.build(status('t2'), chain(3)), 0)
        self.assertEqual(self.marker('ready')['head']['number'], 3)
        self.assertEqual(self.marker('ready')['id'], refresh.ident(self.replica / 'canonical.auto-next'))

    def test_leftover_candidate_without_marker_is_rebuilt(self):
        self.manual(chain(1), 'canonical.auto-next')
        self.assertEqual(self.build(status()), 0)
        self.assertEqual(self.marker('ready')['head']['number'], 2)

    def test_candidate_name_taken_by_a_symlink_halts(self):
        other = self.manual(chain(1), 'elsewhere')
        os.symlink(other, self.replica / 'canonical.auto-next')
        self.assertEqual(self.build(status()), 3)
        self.assertTrue((other / 'db').is_dir())

    def test_finalized_settlement_mismatch_halts_and_leaves_no_candidate(self):
        self.assertEqual(self.build(status(settlements=[settlement(1, 'other')]), chain(1)), 3)
        self.untouched()

    def test_missing_finalized_settlement_halts(self):
        self.assertEqual(self.build(status(settlements=[settlement(1), settlement(2), settlement(3)]), chain(2)), 3)
        self.untouched()

    def test_state_root_mismatch_halts(self):
        self.assertEqual(self.build(status(settlements=[settlement(1, l2_state_root=hx('x'))]), chain(1)), 3)
        self.untouched()

    def test_withdrawal_mismatch_halts(self):
        self.assertEqual(self.build(status(settlements=[settlement(1, withdrawals={'root': hx('x'), 'count': 1})]), chain(1)), 3)
        self.untouched()

    def test_wrong_rebuilt_genesis_halts(self):
        self.assertEqual(self.build(status(), report(genesis='ee' * 32)), 3)
        self.untouched()

    def test_gap_in_the_rebuilt_chain_halts(self):
        self.assertEqual(self.build(status(), report(block(1), block(3))), 3)
        self.untouched()

    def test_failed_rebuild_halts_without_partial_target(self):
        self.assertEqual(self.build(status(), fail=True), 3)
        self.untouched()

    def test_producer_pin(self):
        good = hashlib.sha256((HERE / 'fake_produce.py').read_bytes()).hexdigest()
        self.assertEqual(self.build(status(), None, '--produce-sha256', 'ab' * 32), 3)
        self.untouched()
        self.assertEqual(self.build(status(), None, '--produce-sha256', good), 0)
        self.assertIsNotNone(self.marker('ready'))

    def test_halt_file_stops_both_stages(self):
        (self.work / 'halt').write_text('{"reason": "test"}')
        self.assertEqual(self.build(status()), 3)
        self.assertEqual(self.swap(), 3)
        self.untouched()

    def test_second_instance_does_nothing(self):
        import fcntl
        with open(self.work / 'lock', 'w') as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertEqual(self.build(status()), 0)
        self.untouched()


class Swap(Case):
    def test_no_marker_is_a_no_op(self):
        self.assertEqual(self.swap(), 0)
        self.assertEqual(self.calls(), [])

    def test_first_run_swaps_and_publishes(self):
        old = inode(self.replica / 'canonical')
        self.assertEqual(self.tick(status(settlements=[settlement(1), settlement(2)]), chain(3)), 0)
        self.assertEqual(self.calls(), ['is-active', 'stop', 'start'])
        self.assertEqual(self.served(), 3)
        self.assertEqual(self.rpc_head(), (3, hx('h', 3), hx('s', 3)))
        kept = [n for n in self.names() if n.startswith('canonical.auto-prev-')]
        self.assertEqual(len(kept), 1)
        self.assertEqual(inode(self.replica / kept[0]), old)
        self.assertEqual(self.names(), ['canonical', kept[0], 'refresh'])
        self.assertIsNone(self.marker('ready'))
        generation = self.marker('generation')
        self.assertEqual(generation['head']['number'], 3)
        self.assertEqual(generation['id'], refresh.ident(self.replica / 'canonical'))

    def test_same_tip_after_publishing_skips_the_rebuild(self):
        self.tick(status())
        self.assertEqual(self.build(status(), fail=True), 0)  # a rebuild would fail
        self.assertEqual(self.swap(), 0)
        self.assertEqual(self.calls(), ['is-active', 'stop', 'start'])

    def test_new_tip_same_chain_does_not_restart_the_rpc(self):
        self.tick(status())
        served = refresh.ident(self.replica / 'canonical')
        self.assertEqual(self.tick(status('t2')), 0)
        self.assertEqual(refresh.ident(self.replica / 'canonical'), served)
        self.assertEqual(self.calls(), ['is-active', 'stop', 'start'])
        self.assertNotIn('canonical.auto-next', self.names())
        self.assertEqual((self.work / 'seen-tip').read_text(), 't2')

    def test_grown_chain_swaps_prunes_own_copies_and_keeps_manual_ones(self):
        self.manual(chain(1), 'canonical.prev-20261217T165419Z')
        self.manual(chain(1), 'canonical.next.unswapped-20261201')
        self.manual(chain(1), 'canonical.auto-failed-20260101T000000Z')
        for i in range(1, 6):
            REAL_SLEEP(1.05)  # names of kept copies have 1 s resolution
            self.assertEqual(self.tick(status(f't{i}', [settlement(n) for n in range(1, i + 2)]), chain(i + 2)), 0)
            self.assertEqual(self.served(), i + 2)
        # Copies are pruned by the unprivileged stage, so the one made by the last swap goes at the next tick.
        self.assertEqual(sum(n.startswith('canonical.auto-prev-') for n in self.names()), refresh.KEEP_PREVIOUS + 1)
        newest = sorted(n for n in self.names() if n.startswith('canonical.auto-prev-'))[-refresh.KEEP_PREVIOUS:]
        self.assertEqual(self.tick(status('t5', [settlement(n) for n in range(1, 7)]), chain(7)), 0)
        names = self.names()
        self.assertEqual([n for n in names if n.startswith('canonical.auto-prev-')], newest)
        for kept in ('canonical.prev-20261217T165419Z', 'canonical.next.unswapped-20261201', 'canonical.auto-failed-20260101T000000Z'):
            self.assertIn(kept, names)
        self.assertEqual(self.calls(), ['is-active', 'stop', 'start'] * 5)

    def test_shrunk_chain_halts_and_keeps_serving(self):
        self.tick(status(), chain(3))
        self.assertEqual(self.tick(status('t2'), chain(2)), 3)
        self.assertEqual(self.served(), 3)
        self.assertNotIn('canonical.auto-next', self.names())

    def test_rewritten_chain_halts_and_keeps_serving(self):
        self.tick(status(), chain(2))
        self.assertEqual(self.tick(status('t2'), chain(3, 'x')), 3)
        self.assertEqual(self.rpc_head(), (2, hx('h', 2), hx('s', 2)))

    def test_shrunk_chain_recovers_when_the_block_is_settled_again(self):
        self.tick(status(), chain(3))
        self.assertEqual(self.tick(status('t2'), chain(2)), 3)
        REAL_SLEEP(1.05)
        self.assertEqual(self.tick(status('t3'), chain(4)), 0)
        self.assertEqual(self.served(), 4)

    def test_stopped_rpc_stays_stopped_and_the_candidate_waits(self):
        (self.fake / 'running').unlink()
        self.assertEqual(self.tick(status(), chain(3)), 0)
        self.assertEqual(self.calls(), ['is-active'])
        self.assertEqual(self.served(), 2)
        self.assertIsNotNone(self.marker('ready'))
        (self.fake / 'running').touch()
        self.assertEqual(self.tick(status(), chain(3), ), 0)  # same tip: no rebuild, the waiting candidate goes in
        self.assertEqual(self.served(), 3)

    def test_candidate_behind_finality_waits_for_the_next_build(self):
        self.build(status(), chain(3))
        (self.follower / 'status.json').write_text(json.dumps(status('t2', [settlement(n) for n in range(1, 5)])))
        self.assertEqual(self.swap(), 0)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.served(), 2)
        self.assertEqual(self.tick(status('t2', [settlement(n) for n in range(1, 5)]), chain(4)), 0)
        self.assertEqual(self.served(), 4)

    def test_candidate_against_finality_halts_before_any_change(self):
        self.build(status(), chain(3))
        (self.follower / 'status.json').write_text(json.dumps(status('t2', [settlement(1), settlement(2, 'other')])))
        self.assertEqual(self.swap(), 3)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.served(), 2)

    def test_malformed_markers_halt_before_any_change(self):
        self.build(status(), chain(3))
        good = self.marker('ready')
        bad = [dict(good, candidate='canonical'), dict(good, candidate='../x'), dict(good, id='1'), dict(good, id=None),
               dict(good, head=dict(good['head'], number=2)), dict(good, head=dict(good['head'], hash='zz')),
               dict(good, head=dict(good['head'], number=True)), dict(good, chain={'1': good['chain']['1']}),
               dict(good, chain=dict(good['chain'], **{'3': hx('other')})), dict(good, head=None)]
        for marker in bad:
            (self.work / 'ready').write_text(json.dumps(marker))
            self.assertEqual(self.swap(), 3, marker)
        (self.work / 'ready').write_text('[1, 2]')
        self.assertEqual(self.swap(), 3)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.served(), 2)

    def test_marker_behind_a_symlink_is_refused(self):
        self.build(status(), chain(3))
        os.rename(self.work / 'ready', self.root / 'elsewhere.json')
        os.symlink(self.root / 'elsewhere.json', self.work / 'ready')
        self.assertEqual(self.swap(), 3)
        self.assertEqual(self.calls(), [])

    def test_candidate_replaced_after_the_build_is_refused(self):
        self.build(status(), chain(3))
        shutil.rmtree(self.replica / 'canonical.auto-next')
        other = self.manual(chain(3, 'x'), 'canonical.auto-next')  # on ext4 this directory gets the same inode number
        self.assertEqual(self.swap(), 3)
        (other / 'REFRESH-ID').write_text('0' * 32 + '\n')
        self.assertEqual(self.swap(), 3)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.served(), 2)

    def test_candidate_symlink_is_refused(self):
        self.build(status(), chain(3))
        os.rename(self.replica / 'canonical.auto-next', self.root / 'moved')
        os.symlink(self.root / 'moved', self.replica / 'canonical.auto-next')
        self.assertEqual(self.swap(), 3)
        self.assertEqual(self.calls(), [])

    def test_wrong_head_after_the_swap_rolls_back_and_stops_both_stages(self):
        old = inode(self.replica / 'canonical')
        self.build(status(settlements=[settlement(1)]), chain(3))
        candidate = inode(self.replica / 'canonical.auto-next')
        (self.fake / 'rpc-lies').touch()
        self.assertEqual(self.swap(), 1)
        (self.fake / 'rpc-lies').unlink()
        self.assertEqual(self.calls(), ['is-active', 'stop', 'start', 'stop', 'start'])
        self.assertEqual(inode(self.replica / 'canonical'), old)
        self.assertEqual(self.rpc_head(), (2, hx('h', 2), hx('s', 2)))
        failed = [n for n in self.names() if n.startswith('canonical.auto-failed-')]
        self.assertEqual(len(failed), 1)
        self.assertEqual(inode(self.replica / failed[0]), candidate)
        self.assertEqual(self.names(), ['canonical', failed[0], 'refresh'])
        self.assertIsNone(self.marker('ready'))
        self.assertIsNone(self.marker('generation'))
        self.assertEqual(self.marker('halt')['failed'], failed[0])
        self.assertEqual(self.tick(status('t2'), chain(4)), 3)  # stays stopped until an operator removes the file
        self.assertEqual(self.served(), 2)
        (self.work / 'halt').unlink()
        REAL_SLEEP(1.05)
        self.assertEqual(self.tick(status('t2'), chain(4)), 0)
        self.assertEqual(self.served(), 4)

    def test_rpc_that_does_not_start_rolls_back(self):
        self.build(status(), chain(3))
        (self.fake / 'start-fails').touch()
        self.assertEqual(self.swap(), 1)
        self.assertEqual(self.served(), 2)
        self.assertIsNotNone(self.marker('halt'))
        self.assertEqual(self.calls(), ['is-active', 'stop', 'start', 'stop', 'start'])

    def test_rpc_that_does_not_stop_changes_nothing(self):
        old = inode(self.replica / 'canonical')
        self.build(status(), chain(3))
        (self.fake / 'stop-fails').touch()
        self.assertEqual(self.swap(), 3)
        self.assertEqual(inode(self.replica / 'canonical'), old)
        self.assertIn('canonical.auto-next', self.names())
        self.assertIsNone(self.marker('halt'))
        self.assertEqual(self.calls(), ['is-active', 'stop', 'start'])

    def test_interrupted_swap_is_confirmed_on_the_next_tick(self):
        self.build(status(), chain(3))
        os.rename(self.replica / 'canonical', self.replica / 'canonical.auto-prev-20261217T000000Z')
        os.rename(self.replica / 'canonical.auto-next', self.replica / 'canonical')  # killed here, before the marker moved
        self.assertEqual(self.tick(status(), chain(3)), 0)
        self.assertEqual(self.calls(), [])
        self.assertIsNone(self.marker('ready'))
        self.assertEqual(self.marker('generation')['id'], refresh.ident(self.replica / 'canonical'))
        self.assertEqual(self.tick(status('t2'), chain(3)), 0)  # and from here on it is the published generation
        self.assertEqual(self.calls(), [])

    def test_interrupted_swap_that_serves_something_else_stops(self):
        self.build(status(), chain(3))
        os.rename(self.replica / 'canonical', self.replica / 'canonical.auto-prev-20261217T000000Z')
        os.rename(self.replica / 'canonical.auto-next', self.replica / 'canonical')
        (self.fake / 'rpc-lies').touch()
        self.assertEqual(self.tick(status(), chain(3)), 1)
        self.assertIsNotNone(self.marker('halt'))
        self.assertEqual(self.calls(), [])

    def test_orphan_marker_is_removed(self):
        self.build(status(), chain(3))
        shutil.rmtree(self.replica / 'canonical.auto-next')
        self.assertEqual(self.swap(), 3)
        self.assertIsNone(self.marker('ready'))
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.tick(status('t2'), chain(3)), 0)
        self.assertEqual(self.served(), 3)

    def test_database_swapped_by_hand_is_adopted_again(self):
        self.tick(status(), chain(3))
        os.rename(self.replica / 'canonical', self.replica / 'canonical.prev-20261218T000000Z')
        self.manual(chain(3))  # an operator put another directory in place
        REAL_SLEEP(1.05)
        self.assertEqual(self.tick(status('t2'), chain(3)), 0)
        self.assertEqual(self.calls(), ['is-active', 'stop', 'start'] * 2)
        self.assertEqual(self.marker('generation')['id'], refresh.ident(self.replica / 'canonical'))
        self.assertIn('canonical.prev-20261218T000000Z', self.names())

    def test_empty_chain_serves_genesis(self):
        shutil.rmtree(self.replica / 'canonical')
        self.manual(report())
        self.assertEqual(self.tick(status(), report()), 0)
        self.assertEqual(self.marker('generation')['head'], {'number': 0, 'hash': GENESIS, 'state_root': None})


if __name__ == '__main__':
    unittest.main(verbosity=1)
