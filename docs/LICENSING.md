<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Licensing decision of 2026-12-11

## Decision

On 2026-12-11 it was decided that the copyright holder named in this repository is Bloch Inc. and that the
first-party code published here under a permissive licence (`MIT OR Apache-2.0`) is licensed under
`AGPL-3.0-or-later` from this version on. The reason given: of the licences considered, it is the one that best
preserves the rights of Bloch Inc.

Versions published earlier under other terms remain available under those terms. The change governs this
version and later ones.

## What changed

- `LICENSE` at the root is the AGPL-3.0 text (the former `LICENSE-AGPL-3.0`, renamed, same bytes).
- `NOTICE` at the root states the holder, the licence, how to read the licence of a file, every excepted path
  with its reason, the status of earlier versions, where other terms come from, and that no right to names or
  marks is granted.
- `LICENSE-MIT` and `LICENSE-APACHE` stay for the excepted paths only.
- The `SPDX-License-Identifier` line of every first-party file outside the exceptions was replaced on its own
  line, `MIT OR Apache-2.0` to `AGPL-3.0-or-later` (no line added or removed). A file without such a line was
  left without one; `NOTICE` covers it.
- The `license` field of five crate manifests moved to `AGPL-3.0-or-later`:
  `integrations/escrow-journal`, `integrations/execution-artifact`, `integrations/native-domain-devnet`,
  `integrations/reth-execution`, `integrations/sp1-execution/host`.
- The licence section of `README.md` describes the new state.
- `deny.toml` is unchanged: it checks the dependency graph of the root crate, which keeps its licence.

No behaviour changed: only identifier lines, manifest licence fields and documents were edited.

## Exceptions

| Path | Licence kept | Reason |
|---|---|---|
| `Cargo.toml` (root manifest), `src/` | MIT OR Apache-2.0 | The root crate library is compiled into the proof program. The identity of the built program is fixed outside this repository, so no byte of these sources changes. |
| `integrations/sp1-execution/guest/` | MIT OR Apache-2.0 | The proof program itself; same reason. |
| `deployment/mainnet/public-rpc/compat/compat.mjs`, `deployment/mainnet/public-rpc/compat/write.mjs`, `deployment/mainnet/public-rpc/l2rpc-gateway.js`, `deployment/mainnet/public-rpc/render.py`, `deployment/mainnet/withdraw/bloch-l2-withdraw.py` | MIT OR Apache-2.0 | As deployed: launch-kit files whose hashes are recorded in `deployment/mainnet/GO-LIVE-PINS.sha256`. They can follow at a kit roll that refreshes the pins. |
| the two example contracts written by `deployment/mainnet/public-rpc/compat/foundry.sh` | MIT | The lines are inside a pinned launch-kit file. |
| `integrations/production-entrypoint-api/` | MIT OR Apache-2.0 | The hashes of its manifest, lock file and source are recorded in `deployment/workspace-production-node-gap-report.json`. |
| `integrations/reth-execution/src/maintenance/task.rs` | MIT OR Apache-2.0 | Adapted from Reth v2.4.1 (`crates/transaction-pool/src/maintain.rs`); it keeps the licence and notice of its origin (`integrations/reth-execution/third-party/RETH-LICENSE-MIT`). |
| `integrations/reth-execution/reth-snapshot.patch` | MIT OR Apache-2.0 | A patch to Reth source files, under the licence of the files it changes. |
| `tests/fixtures/kzg/` | Apache-2.0 | Third-party verification vectors (ethereum/c-kzg-4844) with their own `LICENSE`. |

Paths that were already `AGPL-3.0-or-later` (`integrations/native-escrow-pq/`,
`integrations/native-state-proof/`, `integrations/settlement-recovery/` and the tools under
`deployment/mainnet/` whose header says so) are unchanged.

## Evidence records

`deployment/partial-implementation-evidence.json` records hashes of four files whose identifier line changed
(`examples/bloch-genesis-identity.rs`, `integrations/reth-execution/src/supervisor.rs`,
`integrations/reth-execution/tests/runtime_lifecycle.rs`,
`integrations/reth-execution/tests/durable_supervisor.rs`), and the build request record lists
`integrations/reth-execution/Cargo.toml`. Those records are not refreshed, by the rule stated in
`tools/run-audited-evidence-step.py`: the steps report the moved inputs and stay gated, as they already did
before this change.
