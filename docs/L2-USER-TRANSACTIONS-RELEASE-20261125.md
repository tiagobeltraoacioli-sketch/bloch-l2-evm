# Release `bloch-l2-2026-11-25-usertx-native-906336fd`: the settled RPC for user transactions

> Host placeholders as in `docs/RELEASE-SIGNING.md`: `HOST_A` = settler / sequencer host, `HOST_B` = build and
> replica host, `SSH_KEY_FILE` = the owner's SSH identity file.

## What it is

The launch release `bloch-l2-2026-11-17-launch-native-906336fd` (build 3d35a0f) with one change: the settled RPC
writes each spool file with mode 0640 instead of 0600, so the settler, another user in the spool directory's read
group, can read it (agent 312, F312-5; `deployment/mainnet/KNOWN-ISSUES.md` section 2). Without it a transaction sent
with the txpool on gets a hash and is never included, and the settler proves empty blocks.

| | |
|---|---|
| Build commit | `d566b826c9248ceca2b5efb72adc87212911a16d` (main `b17b3ae` + the port of `fce8ee2`) |
| Native | `906336fd35f157dac380523b59dee8a5a325175a`, lock `ab7b3a09…cafa` (unchanged) |
| Signing target | `SHA256SUMS`, SHA-256 `52537d0eeafd01c04c92994a412a1897efc2bc58e3c3f80ba36d1769e4278903` |
| `bloch-l2-settled-rpc` | `e6c239fff09c550443b51f35f2a4feee2e54a99edf757ada0ed48804d185b2a4` (was `53e88565…`) |
| `bloch-l2-native-follower` | `d4d2b99a…fe96`, byte-identical to the launch release |
| `bloch-l2-produce-dev` | `598873ae…7db`, byte-identical to the launch release |
| `sequencer_mainnet.py` | `15daa26f…88e2`, unchanged |
| Reproduced | 2026-11-25, fresh clones at the reference WORK path on 45.77 and 136, `JOBS=6`: every artifact, `build.json` and the assembled release folder byte-identical |
| Release folder | `~/l2dexbridge-20261030/l2-usertx-20261125/release/bloch-l2-2026-11-25-usertx-native-906336fd` on both hosts |

No Rust source differs between 3d35a0f and `b17b3ae`; the clock-step and `.partial` fix (D14) and the F5 fix were
already in the launch release. The guest, the SP1 host, the settler, the shadow, the prover and the attestor
packages do not move. Tests: `deployment/mainnet/test_usertx_release_20261125.py`, the settled RPC's own suite
(`a_spooled_file_is_group_readable_and_a_failed_write_leaves_nothing`).

## Signing (owner only)

Sections 2 to 5 of `docs/RELEASE-SIGNING.md`, with this release's folder name and target. The trusted comment:

```text
bloch-l2 release=bloch-l2-2026-11-25-usertx-native-906336fd sha256sums=52537d0eeafd01c04c92994a412a1897efc2bc58e3c3f80ba36d1769e4278903 l2_commit=d566b826c9248ceca2b5efb72adc87212911a16d native_commit=906336fd35f157dac380523b59dee8a5a325175a chain_id=700770 platform=linux-x86_64
```

Check it with `verify_release_signature.py --print-trusted-comment DIR` before signing; sign `SHA256SUMS` into
`SHA256SUMS.minisig` with the release key `1A5D96A5C4955EF7`; verify with
`verify_release_signature.py --release-dir DIR --expect-sha256 52537d0eeafd01c04c92994a412a1897efc2bc58e3c3f80ba36d1769e4278903`.

## Installing on a running host

`follower-rpc/install.sh` now names this release and still refuses an existing installation. A host installed from
the launch release moves with `follower-rpc/upgrade-rpc.sh`, on B first, then on A:

```
sudo bash kit/follower-rpc/upgrade-rpc.sh --artifacts RELEASE_DIR --dry-run
```

```
sudo bash kit/follower-rpc/upgrade-rpc.sh --artifacts RELEASE_DIR
```

It checks the signature and every hash, refuses unless the installed follower is this release's and the installed
settled RPC is the launch release's, keeps the previous binary in `/opt/bloch/l2-mainnet/previous`, swaps by rename,
restarts `bloch-l2-mainnet-rpc` and waits for `eth_chainId`. If the RPC does not answer it puts the previous binary
back by itself. `--rollback` does the same by hand. It changes no unit and no drop-in: `no-txpool.conf` stays, so
the upgrade alone does not enable transactions.

## Enabling user transactions (plan D10, P12 step 2)

State of the gates on 2026-11-25:

| Gate | State |
|---|---|
| Deposit block finalized | Done: inbox 1 of 1 consumed, L2 block 8 finalized |
| F312-5 | Fixed by this release |
| D14 (clock step, `.partial` sweep), F5 (nonce-gap demand) | Already in the launch release |
| R2, DA signature after HF2 | PASS with the pinned signer `700631b0…` on a private net past HF3 (agent 312, block 8) |
| User transactions, withdrawal, attested claim with real proofs | PASS on the launch line (agent 312), with the spool mode changed by hand; this release removes the workaround |
| R3, gas-heavy 15M block and stuck-block recovery | Drill running (agent 430, `agents/430-r3-launch-heavy-block.md`); not enabled before its result |
| Replica B rebuilt from L1 (K5) | Done 2026-11-25 16:17 UTC, block 8 equal to A; still manual |
| DA key funded | Not yet: balance 0 at the DA funding script hash (owner) |
| D2, dedicated prover | Host A runs only the L2 units; decided with the R3 result |

Then P12 step 2 of `docs/L2-MAINNET-GO-LIVE.md` as written: set `user_transactions`, restart the settler, remove
`no-txpool.conf` on A, reload, restart the RPC. `no-txpool.conf` stays on B.
