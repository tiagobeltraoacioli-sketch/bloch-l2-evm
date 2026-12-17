#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Keep the L2 database of a follower-rpc replica host current (server B of L2 mainnet).

Derived from deployment/mainnet/replica/replica_refresh.py: the same checks of the follower status, the same
rebuild and the same checks of the rebuilt chain. The layout differs. On this host the settled RPC serves the
real directory REPLICA/canonical, so a new database goes in by renaming directories under a stopped RPC, as the
operator did by hand on 2026-11-25 and 2026-12-17. The stop and the start need root, so there are two stages:

  build  unprivileged, no network. When the follower's verified tip moved, rebuilds REPLICA/canonical.auto-next
         from the follower's verified L1 blocks and checks it. If the settled chain grew, it leaves the marker
         REPLICA/refresh/ready. A rebuild that changes nothing is discarded, so the RPC does not restart.
  swap   root. With a ready candidate and an active RPC unit: stops the RPC, renames the directories, starts the
         RPC and checks what it serves. If the RPC does not serve the expected head, the previous database goes
         back and REPLICA/refresh/halt stops both stages until an operator removes that file.

The served database before each swap is kept as canonical.auto-prev-<UTC time>; the newest two are kept. Only
names that start with canonical.auto- are ever created or removed here. Directories of the manual procedure
(canonical.next, canonical.prev-*) are never touched.

Every directory this program builds carries a random id in the file REFRESH-ID beside db, static and rocks, and
the markers name that id. An inode number does not identify a directory: ext4 gives the number of a removed
directory to the next one created. The RPC and the producer open the three stores by name and ignore the file.

Exit 0: done, unchanged, waiting or deferred. Exit 3: halt, the served database is untouched. Exit 1: a swap
was rolled back. Neither stage holds a secret. Only the swap stage opens a socket: the RPC on loopback.
"""
import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

NETWORK = 'f47d3e498ff978e34471dafff5f94fe139fc3ff489b1a00f469c030258311966'
CHAIN_ID = 700770
L2_GENESIS = '632e45ae778da371a88dc1ae430193aa77eabb67a11de18e84fea7d20d11f468'
NETWORK_ARGS = ['--rules', 'mainnet', '--domain', '1c3f8772d0bdfc22f33efce250a4f471343587859f815f083cfee69d3b6f0733',
                '--genesis-time', '1786656679']
TIMESTAMP_RULE = '1:1786656679:30000'
SCHEMA = 'bloch.l2.native-follower-status.v2'
SCHEMA_V3 = 'bloch.l2.native-follower-status.v3'

SERVED = 'canonical'
CANDIDATE = 'canonical.auto-next'
PREVIOUS = 'canonical.auto-prev-'
FAILED = 'canonical.auto-failed-'
OWN_PREVIOUS = re.compile(r'canonical\.auto-prev-\d{8}T\d{6}Z')
ID_FILE = 'REFRESH-ID'
ID = re.compile(r'[0-9a-f]{32}')
KEEP_PREVIOUS = 2
HEX64 = re.compile(r'[0-9a-f]{64}')
MAX_MARKER = 8 << 20


class Halt(Exception):
    pass


def log(event, **fields):
    print(json.dumps({'event': event, 'time': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), **fields}), flush=True)


def write_atomic(path, text):
    """Readable by the other stage under either umask, and never written through a symlink."""
    tmp = path.with_name(path.name + '.tmp')
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644), 'w') as f:
        f.write(text)
    os.replace(tmp, path)


def real_dir(path):
    """A directory, not a symlink to one."""
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def read_small(path):
    """The bytes of a small regular file, or None if it does not exist. Never follows a symlink: the swap stage
    reads files of the unprivileged stage as root."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Halt(f'{path}: {e.strerror}') from None
    with os.fdopen(fd, 'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise Halt(f'{path} is not a regular file')
        data = f.read(MAX_MARKER + 1)
    if len(data) > MAX_MARKER:
        raise Halt(f'{path} is too large')
    return data


def read_marker(path):
    data = read_small(path)
    if data is None:
        return None
    try:
        marker = json.loads(data)
    except ValueError:
        raise Halt(f'{path} is not valid JSON') from None
    if not isinstance(marker, dict):
        raise Halt(f'{path} is not a JSON object')
    return marker


def settlements_of(status, path):
    """Every finalized settlement of a follower status, oldest first: the list in schema v2, or the log beside the file
    in schema v3, which must hold exactly what the status names. Every entry is compared with the rebuilt chain later."""
    if status.get('schema') != SCHEMA_V3:
        return status.get('finalized_settlements', [])
    log_ = status.get('settlement_log') or {}
    name, entries, size = log_.get('file'), log_.get('entries'), log_.get('bytes')
    if not isinstance(name, str) or not name or '/' in name or name in ('.', '..'):
        raise ValueError('the follower status names a bad settlement log')
    data = b''
    if entries:
        with open(Path(path).with_name(name), 'rb') as f:
            data = f.read(size)
    lines = data.splitlines()
    if len(data) != size or len(lines) != entries:
        raise ValueError('the follower settlement log does not match its status')
    settlements = [json.loads(line) for line in lines]
    if [s.get('l2_number') for s in settlements] != list(range(1, len(settlements) + 1)):
        raise ValueError('the follower settlement log is not contiguous from block 1')
    recent = status.get('finalized_settlements_recent') or []
    if entries and (not recent or settlements[-len(recent):] != recent):
        raise ValueError('the follower settlement log differs from its status')
    return settlements


def read_status(path, max_age, now):
    """The follower's status, or None while it is still replaying. A status for anything else is a halt."""
    try:
        status = json.loads(Path(path).read_text())
    except FileNotFoundError:
        return None
    except ValueError:
        raise Halt('the follower status is not valid JSON') from None
    if not isinstance(status, dict):
        raise Halt('the follower status is not a JSON object')
    if status.get('schema') not in (SCHEMA, SCHEMA_V3) or status.get('network') != NETWORK or status.get('chain_id') != CHAIN_ID \
            or status.get('production_finality') is not False:
        raise Halt('the follower status is for another network or schema')
    genesis = status.get('l2_genesis') or {}
    if genesis.get('hash') != L2_GENESIS:
        raise Halt(f'the follower reports L2 genesis {genesis.get("hash")}, not the pin')
    if genesis.get('finalized') is not True or now - status.get('written_at_unix', 0) > max_age:
        return None
    try:
        status['finalized_settlements'] = settlements_of(status, path)
    except (OSError, ValueError) as e:
        raise Halt(f'follower settlement log: {e}') from None
    return status


def rebuild(produce, native, target, timeout, attempts=3):
    done = None
    for _ in range(attempts):  # the follower may be appending to its index
        done = subprocess.run([produce, 'reconstruct', '--target', str(target), '--l1-follower', str(native),
                               '--timestamp-rule', TIMESTAMP_RULE, *NETWORK_ARGS],
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=timeout)
        if done.returncode == 0:
            return json.loads(done.stdout)
        shutil.rmtree(target, ignore_errors=True)
        time.sleep(2)
    raise Halt(f'reconstruct failed: {done.stderr.strip()[-800:]}')


def check_report(report, status, previous):
    """The rebuilt chain must hold the pin, every finalized settlement and every block published before."""
    if report.get('genesis') != L2_GENESIS:
        raise Halt(f'the rebuilt L2 genesis {report.get("genesis")} differs from the pin')
    listed = report.get('blocks', [])
    if [b.get('number') for b in listed] != list(range(1, len(listed) + 1)):
        raise Halt('the rebuilt chain is not contiguous from block 1')
    blocks = {b['number']: b for b in listed}
    # read_status puts the whole log of a schema v3 status in this list; a status without it still has its newest.
    for s in status.get('finalized_settlements') or status.get('finalized_settlements_recent', []):
        b = blocks.get(s['l2_number'])
        if b is None or (b['hash'], b['state_root']) != (s['l2_hash'], s['l2_state_root']) or \
                (s.get('withdrawals') and s['withdrawals'] != {'root': b['withdrawal_root'], 'count': b['withdrawal_count']}):
            raise Halt(f'L2 block {s["l2_number"]} rebuilt from L1 differs from the finalized settlement')
    for number, block_hash in (previous or {}).get('chain', {}).items():
        b = blocks.get(int(number))
        if b is None or b['hash'] != block_hash:
            raise Halt(f'L2 block {number} was published before and the rebuild no longer holds it')


def check_pin(produce, expected):
    if not expected:
        return
    digest = hashlib.sha256()
    with open(produce, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        raise Halt(f'{produce} has sha256 {digest.hexdigest()}, not the pinned {expected}')


def check_halt(work):
    data = read_small(work / 'halt')
    if data is not None:
        raise Halt(f'stopped by {work / "halt"} ({data[:600].decode("utf-8", "replace").strip()}); '
                   'look at the journal of the swap unit, then remove that file to resume')


def ident(directory):
    """The id the build stage gave a directory, or None for a directory this program did not build."""
    try:
        data = read_small(Path(directory) / ID_FILE)
    except Halt:
        return None
    text = data.decode('ascii', 'replace').strip() if data is not None else ''
    return text if ID.fullmatch(text) else None


def prune(replica):
    """Remove the copies this program made before earlier swaps, except the newest KEEP_PREVIOUS."""
    own = sorted(p for p in replica.iterdir() if OWN_PREVIOUS.fullmatch(p.name) and real_dir(p))
    for path in own[:-KEEP_PREVIOUS]:
        shutil.rmtree(path, ignore_errors=True)
        log('pruned', directory=path.name)


def build(a):
    replica = Path(a.replica_dir)
    work = replica / 'refresh'
    check_halt(work)
    check_pin(a.produce, a.produce_sha256)
    follower = Path(a.follower_dir)
    now = time.time()
    status = read_status(follower / 'status.json', a.max_status_age, now)
    if status is None:
        log('waiting-for-follower')
        return 0
    prune(replica)
    served, candidate = replica / SERVED, replica / CANDIDATE
    ready_path, meta_path, seen_path = work / 'ready', work / 'generation', work / 'seen-tip'
    previous = read_marker(meta_path)
    pending = read_marker(ready_path)
    # `generation` describes the served database only while that directory is the one this program swapped in.
    ours = previous is not None and real_dir(served / 'db') and ident(served) is not None and ident(served) == previous.get('id')
    tip = status.get('verified_tip')
    seen = read_small(seen_path)
    seen = seen.decode('utf-8', 'replace') if seen is not None else None
    if pending is not None and not os.path.lexists(candidate) and ident(served) is not None and ident(served) == pending.get('id'):
        log('swap-unconfirmed', head=(pending.get('head') or {}).get('number'))  # the swap stage confirms or halts
        return 0
    waiting = pending is not None and real_dir(candidate) and ident(candidate) is not None and ident(candidate) == pending.get('id')
    if seen == tip and (ours or waiting):
        log('unchanged', verified_tip=tip, candidate_waiting=waiting)
        return 0
    # The candidate name is reserved for this program: what is left there is an interrupted or deferred run.
    try:
        os.unlink(ready_path)
    except FileNotFoundError:
        pass
    if os.path.lexists(candidate):
        if not real_dir(candidate):
            raise Halt(f'{candidate} is not a directory')
        shutil.rmtree(candidate)
    started = time.time()
    report = rebuild(a.produce, follower / 'native', candidate, a.timeout)
    try:
        check_report(report, status, previous)
    except Halt:
        shutil.rmtree(candidate, ignore_errors=True)
        raise
    blocks = report['blocks']
    chain = {str(b['number']): b['hash'] for b in blocks}
    seconds = round(time.time() - started, 1)
    if ours and chain == previous.get('chain'):
        shutil.rmtree(candidate, ignore_errors=True)
        write_atomic(seen_path, tip)
        log('unchanged-after-rebuild', verified_tip=tip, native_blocks=report.get('native_blocks'), seconds=seconds)
        return 0
    head = {'number': blocks[-1]['number'], 'hash': blocks[-1]['hash'], 'state_root': blocks[-1]['state_root']} if blocks \
        else {'number': 0, 'hash': report['genesis'], 'state_root': None}
    token = os.urandom(16).hex()
    write_atomic(candidate / ID_FILE, token + '\n')
    write_atomic(ready_path, json.dumps({
        'candidate': CANDIDATE, 'id': token, 'genesis': report['genesis'], 'settled': report.get('settled'),
        'head': head, 'native_blocks': report.get('native_blocks'), 'verified_tip': tip, 'chain': chain,
        'built_at': time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(now))}))
    write_atomic(seen_path, tip)
    log('candidate-ready', head=head, settled=report.get('settled'), native_blocks=report.get('native_blocks'), seconds=seconds)
    return 0


def checked_marker(marker):
    """The fields of a ready marker that the swap stage acts on. It reads them as root from a file of the build user."""
    head, chain = marker.get('head'), marker.get('chain')
    number = head.get('number') if isinstance(head, dict) else None
    ok = (marker.get('candidate') == CANDIDATE and isinstance(marker.get('id'), str) and ID.fullmatch(marker['id'])
          and type(number) is int and number >= 0
          and isinstance(head.get('hash'), str) and HEX64.fullmatch(head['hash'])
          and (head.get('state_root') is None or (isinstance(head['state_root'], str) and HEX64.fullmatch(head['state_root'])))
          and isinstance(chain, dict) and len(chain) == number
          and all(isinstance(chain.get(str(n)), str) and HEX64.fullmatch(chain[str(n)]) for n in range(1, number + 1))
          and (number == 0 or chain[str(number)] == head['hash']))
    if not ok:
        raise Halt('the ready marker is malformed')
    return head, chain


def rpc(url, method, params):
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode()
    request = urllib.request.Request(url, data=body, headers={'content-type': 'application/json'})
    with urllib.request.urlopen(request, timeout=5) as answer:
        return json.loads(answer.read(4 << 20)).get('result')


def served_block(url, tag):
    """(number, hash, state root) of a block the RPC serves, without 0x, or None if it does not answer one."""
    try:
        block = rpc(url, 'eth_getBlockByNumber', [tag, False])
        return int(block['number'], 16), block['hash'][2:], block['stateRoot'][2:]
    except Exception:
        return None


def serves(url, head, last):
    """What the RPC answers, and whether it is the expected chain: this chain id, the candidate's head, and the last
    settlement this host finalized by its own replay."""
    got = served_block(url, 'latest')
    if got is None or got[:2] != (head['number'], head['hash']) or (head['state_root'] is not None and got[2] != head['state_root']):
        return got, False
    try:
        if rpc(url, 'eth_chainId', []) != hex(CHAIN_ID):
            return got, False
    except Exception:
        return got, False
    if last is not None and served_block(url, hex(last['l2_number'])) != (last['l2_number'], last['l2_hash'], last['l2_state_root']):
        return got, False
    return got, True


def wait_serves(a, head, last):
    got = None
    for _ in range(max(1, a.wait // 3)):
        time.sleep(3)
        got, ok = serves(a.rpc_url, head, last)
        if ok:
            return got, True
    return got, False


def systemctl(a, *verb):
    try:
        return subprocess.run([a.systemctl, *verb, a.rpc_unit], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              timeout=180).returncode
    except (OSError, subprocess.TimeoutExpired):
        return 124


def latch(work, reason, **fields):
    write_atomic(work / 'halt', json.dumps({'time': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'reason': reason, **fields}))


def swap(a):
    replica = Path(a.replica_dir)
    work = replica / 'refresh'
    check_halt(work)
    ready_path = work / 'ready'
    marker = read_marker(ready_path)
    if marker is None:
        return 0
    head, chain = checked_marker(marker)
    status = read_status(Path(a.follower_dir) / 'status.json', a.max_status_age, time.time())
    if status is None:
        log('waiting-for-follower')
        return 0
    finalized = status.get('finalized_settlements') or []
    for s in finalized:  # the candidate must agree with every settlement this host finalized by its own replay
        if s['l2_number'] > head['number']:
            log('stale-candidate', head=head['number'], finalized=finalized[-1]['l2_number'])  # the next build replaces it
            return 0
        if chain.get(str(s['l2_number'])) != s['l2_hash']:
            raise Halt(f'the candidate differs from the finalized settlement of L2 block {s["l2_number"]}')
    last = finalized[-1] if finalized else None
    served, candidate = replica / SERVED, replica / CANDIDATE
    if not os.path.lexists(candidate):
        if not (real_dir(served) and ident(served) == marker['id']):
            os.unlink(ready_path)
            raise Halt('the ready marker named a candidate that is gone; marker removed')
        # An earlier swap was interrupted after the renames. Confirm what the RPC serves, or stop.
        got, ok = wait_serves(a, head, last)
        if not ok:
            latch(work, 'after an interrupted swap the RPC does not serve the expected head', expected=head, got=got)
            os.unlink(ready_path)
            log('interrupted-swap-unconfirmed', expected=head, got=got)
            return 1
        os.rename(ready_path, work / 'generation')
        log('published', head=head, recovered=True)
        return 0
    owner = os.lstat(replica).st_uid
    for path in (candidate, candidate / 'db', served):
        if not real_dir(path) or os.lstat(path).st_uid != owner:
            raise Halt(f'{path} is not a directory of the replica user')
    if ident(candidate) != marker['id']:
        raise Halt('the candidate is not the directory the build stage checked')
    if systemctl(a, 'is-active', '--quiet') != 0:
        log('rpc-unit-not-active', unit=a.rpc_unit)  # an RPC the operator stopped stays stopped; the candidate waits
        return 0
    before = served_block(a.rpc_url, 'latest')
    stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
    previous, failed = replica / (PREVIOUS + stamp), replica / (FAILED + stamp)
    if os.path.lexists(previous) or os.path.lexists(failed):
        raise Halt(f'{previous} or {failed} already exists')
    if systemctl(a, 'stop') != 0:
        systemctl(a, 'start')
        raise Halt(f'could not stop {a.rpc_unit}; nothing was renamed')
    moved = False
    try:
        os.rename(served, previous)
        moved = True
        os.rename(candidate, served)
    except BaseException as e:
        if moved:
            os.rename(previous, served)
        systemctl(a, 'start')
        raise Halt(f'rename failed ({e}); the previous database is in place') from None
    started = systemctl(a, 'start')
    got, ok = wait_serves(a, head, last) if started == 0 else (None, False)
    if ok:
        os.rename(ready_path, work / 'generation')
        log('published', head=head, before=before, kept=previous.name)
        return 0
    log('swap-failed', expected=head, got=got, start_exit=started)
    systemctl(a, 'stop')
    try:
        os.rename(served, failed)
        os.rename(previous, served)
        restored = 'the previous database was put back'
    except OSError as e:
        restored = f'putting the previous database back failed ({e}); it is {previous.name}'
    restarted = systemctl(a, 'start')
    back = None
    for _ in range(10):
        time.sleep(3)
        back = served_block(a.rpc_url, 'latest')
        if back is not None:
            break
    latch(work, f'the RPC did not serve the expected head after a swap; {restored}',
          expected=head, got=got, failed=failed.name, serving_again=back)
    os.unlink(ready_path)
    log('rolled-back', outcome=restored, failed=failed.name, serving=back, start_exit=restarted)
    return 1


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    p.add_argument('stage', choices=('build', 'swap'))
    p.add_argument('--replica-dir', default='/var/lib/bloch-l2-mainnet-replica')
    p.add_argument('--follower-dir', default='/var/lib/bloch-l2-mainnet-follower')
    p.add_argument('--produce', default='/opt/bloch/l2-mainnet-tools/bloch-l2-produce-dev')
    p.add_argument('--produce-sha256', default='')
    p.add_argument('--max-status-age', type=int, default=3600)
    p.add_argument('--timeout', type=int, default=1800)
    p.add_argument('--rpc-url', default='http://127.0.0.1:18955')
    p.add_argument('--rpc-unit', default='bloch-l2-mainnet-rpc.service')
    p.add_argument('--systemctl', default='/usr/bin/systemctl')
    p.add_argument('--wait', type=int, default=90)
    a = p.parse_args(argv)
    replica = Path(a.replica_dir)
    work = replica / 'refresh'
    try:
        if not real_dir(replica):
            raise Halt(f'{replica} is not a directory')
        if a.stage == 'build':
            work.mkdir(mode=0o750, exist_ok=True)
        if not real_dir(work):
            raise Halt(f'{work} is not a directory')
        lock = os.open(work / 'lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o644)
    except (Halt, OSError) as e:
        log('halt', stage=a.stage, reason=str(e))
        return 3
    with os.fdopen(lock, 'r+') as held:
        try:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log('already-running', stage=a.stage)
            return 0
        try:
            return build(a) if a.stage == 'build' else swap(a)
        except Halt as e:
            log('halt', stage=a.stage, reason=str(e))
            return 3


if __name__ == '__main__':
    sys.exit(main())
