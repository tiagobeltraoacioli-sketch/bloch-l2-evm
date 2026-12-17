# Replica database refresh for a follower/RPC host without a settler

On the settler host the settled RPC serves the sequencer's own database. A second host installed from
`deployment/mainnet/follower-rpc` has no sequencer: its RPC serves a copy, `/var/lib/bloch-l2-mainnet-replica/canonical`,
rebuilt from L1 data with `bloch-l2-produce-dev reconstruct`. Until 2026-12-17 an operator rebuilt and swapped that
copy by hand, and the public gateway stops answering from a host that is behind its peer by more than its
`--max-lag` setting. This package does the same rebuild, check and swap on a timer.

It is not `deployment/mainnet/replica`. That kit is a standalone replica with its own layout (generations behind
a symlink, port 18965). This one adds a refresh to the layout that `follower-rpc/install.sh` leaves on a host, where
the RPC unit names the real directory `canonical`. `replica_refresh.py` keeps that kit's status checks, rebuild
and chain checks; the difference is how the new database goes in.

## What runs

| Unit | Runs as | Does | Limits |
|---|---|---|---|
| `bloch-l2-mainnet-replica-refresh.timer` | | 5 min after boot, then 5 min after each run | |
| `bloch-l2-mainnet-replica-refresh.service` | `bloch-l2-mainnet-replica` | stage `build`: when the follower's verified tip moved, rebuilds `canonical.auto-next`, checks it, and leaves `refresh/ready` if the settled chain grew | no network, 3 GB, 100% CPU, `canonical` read-only |
| `bloch-l2-mainnet-replica-swap.service` | root | stage `swap`: started after every successful build, skipped unless `refresh/ready` exists. Stops the RPC, renames, starts it, checks what it serves | loopback only, writes only under the replica directory |

A rebuild that changes nothing is discarded and the RPC does not restart. A swap takes the RPC of this host down
for about 3 s; the gateway of the host answers from its peer meanwhile.

## Checks

Build stage, before a candidate is offered (exit 3 and no candidate otherwise):

- the follower status is for this network, chain id and L2 genesis and claims no production finality. A status
  older than an hour, or one that does not report the L2 genesis final yet, means waiting (exit 0);
- the producer binary has the pinned sha256;
- the rebuilt chain starts at the pinned genesis and is contiguous from block 1;
- every settlement the follower finalized by its own replay is in it, with the same hash, state root and
  withdrawal commitment;
- every block this program published before is still in it with the same hash.

Swap stage, as root, on a marker written by the unprivileged stage:

- the marker is well formed and names the reserved candidate directory, which is a real directory of the replica
  user and carries the id the build stage gave it;
- the candidate agrees with every finalized settlement of the follower status, read again. A candidate that is
  behind finality waits for the next build;
- the RPC unit is active. An RPC that an operator stopped stays stopped and the candidate waits;
- after the start, within 90 s, the RPC serves this chain id, the candidate's head (number, hash, state root)
  and the last finalized settlement. If not, the previous database goes back, the candidate is kept as
  `canonical.auto-failed-<UTC time>`, and the file `refresh/halt` stops both stages until an operator removes it.

## Files and state

- `/opt/bloch/l2-mainnet-replica-refresh/replica_refresh.py`, with `SHA256SUMS` of the four installed files.
- `/var/lib/bloch-l2-mainnet-replica/refresh/`: `generation` (the published chain), `ready` (a candidate waiting
  for the swap), `seen-tip`, `halt`, `lock`.
- `canonical.auto-prev-<UTC time>`: the database served before each swap. The newest two are kept.
- Only names that start with `canonical.auto-` are created or removed. `canonical.next` and `canonical.prev-*`
  of the manual procedure are never touched.
- Every directory the build stage makes carries a random id in `REFRESH-ID`, beside `db`, `static` and `rocks`.
  An inode number does not identify a directory: ext4 gives the number of a removed directory to the next one
  created.

## Install

`install.sh` refuses a settler host, a host without the follower/RPC package, a producer other than the pinned
one, a changed file, and a host where any of the files already exists. It starts and enables nothing.

```
./install.sh
```

```
sudo systemctl start bloch-l2-mainnet-replica-refresh.service
```

```
sudo systemctl enable --now bloch-l2-mainnet-replica-refresh.timer
```

The first run has no `generation` yet, so it rebuilds and swaps even when the chain is the same: watch it.

## Operate

```
sudo journalctl -u bloch-l2-mainnet-replica-refresh -u bloch-l2-mainnet-replica-swap --since today | grep event
```

Events: `unchanged`, `unchanged-after-rebuild`, `candidate-ready`, `published`, `pruned`, `waiting-for-follower`,
`rpc-unit-not-active`, `stale-candidate`, `already-running`, `halt`, `swap-failed`, `rolled-back`, and after a swap
that was interrupted between the renames and its last step, `swap-unconfirmed` and `interrupted-swap-unconfirmed`.

- A unit in `systemctl --failed` with a `halt` event and no `refresh/halt` file is retried at the next run.
  "Published before and the rebuild no longer holds it" clears by itself when the settlement is on L1 again.
- With a `refresh/halt` file nothing runs. Read the reason in the file and the journal of the swap unit, then
  remove the file.
- Before a manual swap or an upgrade of the RPC binary, turn the timer off and turn it on afterwards. A
  directory swapped in by hand has no `REFRESH-ID`, so the next run replaces it with its own rebuild.

```
sudo systemctl disable --now bloch-l2-mainnet-replica-refresh.timer
```

Nothing alerts on a halt. The symptom is the unit in `systemctl --failed`, or the peer falling behind in the
gateway's `/health`.

## What to expect

- `latest` on this host is the newest settled block in the follower's verified L1 blocks. On 2026-12-17 the
  follower's verified tip was 2 to 3 epochs behind the wall clock and moved once per epoch, so a new L2 block
  shows here about 30 to 60 minutes after its settlement. `finalized` and `safe` still come from the follower
  status, as before.
- Measured on mainnet on 2026-12-17 (99 L2 blocks, 164,191 native blocks): a rebuild takes 5 s and 115 MB.

## Tests

```
python3 -I tests/test_refresh.py
```

45 tests with a fake producer, a fake `systemctl` and a fake RPC on loopback. Run them on Linux as well as on
macOS: the inode reuse above shows only on ext4.

Installed on the second RPC host of L2 mainnet on 2026-12-17: the units ran under systemd, the first run rebuilt
and swapped, and all 100 blocks (0 to 99) matched the public gateway, which answers from the settler host, by hash,
state root and transaction count.
A swap on a new L2 block had not yet been seen when this was written.
