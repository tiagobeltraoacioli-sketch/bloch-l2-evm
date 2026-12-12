<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# bloch-l2-evm


**Branches pushed on 2026-11-17** (which line is what, audited, reviewed or work in progress, and how to verify it): [BRANCHES.md](BRANCHES.md).

> **Experimental developer EVM; production L2 delivery remains incomplete.**
> This repository contains the signed Cancun execution core, an isolated
> synthetic Reth developer node, wallet acceptance tests and SP1 core-proof
> qualification. Native consensus-enforced deposits, settlement and withdrawals
> remain unfinished. Nothing here is deployed or value-bearing. Targeted
> conformance tests do not establish full ethereum/tests or EEST conformance.

The internal execution audit and its regression history are recorded in
[`AUDITORIA-L2.md`](AUDITORIA-L2.md) (Portuguese) and
[`tests/audit_regressions.rs`](tests/audit_regressions.rs).

The [second-pass security audit](SECURITY-AUDIT-2026-09-07.md) documents
additional fixes for sparse-proof completeness, canonical decoding, the Cancun
hardfork boundary, transaction-field consistency, and configured head access.
It also records the remaining L1 authentication and proof-system integration
requirements. The [L2 wallet boundary](WALLET-COMPATIBILITY.md) now authenticates
original signed Ethereum bytes in host execution and guest verification; native
Bloch L1 authorization remains PQ-only. The included EIP-1193 client adapter is
ready to integrate with an application. The separate pinned Reth host now has an
[isolated developer executable](integrations/reth-execution/DEVNODE.md) with
synthetic funding, real HTTP, automatic mining and orderly database restart.
The [real MetaMask UI acceptance](wallets/browser/README.md) now covers connection,
rejection, signing, deployment/call and state after restart. The
[RPC compatibility matrix](integrations/reth-execution/RPC-COMPATIBILITY.md)
records logs, filters, revert handling and other exercised behavior. The
[Solidity acceptance](wallets/SOLIDITY.md) compiles for Cancun and exercises
ABI deployment, events, custom errors and state persistence through ethers.
The [SP1 harness](integrations/sp1-execution/host/README.md) records actual proof
results and costs separately from ordinary guest execution. The optional
[WebSocket transport](integrations/reth-execution/WEBSOCKET.md) and
[three-block proof-chain rehearsal](docs/PROOF-CHAIN-REHEARSAL.md) are also
qualified for the isolated synthetic workflow. Native derivation, consensus
settlement, broader compatibility and production proof integration remain open.
Regressions live in `tests/deep_security.rs`.

The original scaffold described PoW anchoring. Current modular integration work
targets Genesis-4 headers and native state commitments; the earlier PoW finality
assumptions do not describe that integration. See
[MODULAR-EXECUTION.md](MODULAR-EXECUTION.md) and
[the native state adapter](integrations/native-state-proof/README.md).
Writing an ordinary transaction containing a hash does not enforce settlement.
Consensus-enforced escrow/inbox transitions, finality authentication and native
integration of the proof verifier remain required before this local
implementation can settle real assets. All examples use synthetic,
zero-real-value inputs.

The native gas-token model is an L2 representation of **bridged BLCH**:
zero issuance, never sold, and never
burned by the protocol. The EVM's EIP-6780 `SELFDESTRUCT`-to-self can still
destroy value; the executor measures that per transaction and commits the
running total, so `total_native == total_minted - total_burned` always holds
(audit finding C11).

## Local modular execution boundary

`domain::EvmDomain` now binds network/module/runtime identity, immutable execution
parameters, ordered inputs and sequential state roots to actual signed EVM
re-execution. Run `cargo run --locked --example modular_evm` for a zero-value local
demonstration. This is not an on-chain verifier, proof backend or working rollup.
`l1::authenticate_body` additionally checks Genesis-4 header ancestry and full
transaction-body commitments against an externally trusted checkpoint; finality
authentication and escrow derivation remain pending. From that verified body,
`l1::authenticate_exact_transaction` can prove the position of one exact,
unique native transaction without treating its bytes as a settlement or
finalized-L2 certificate. The dormant `native_settlement` kernel defines a
fixed, policy-pinned and replay-safe transition shape for an isolated devnet.
It now has a concrete pinned SP1 Groth16 verifier, an exact-inclusion admission
adapter and a Unix single-writer rollback-detecting store. These remain dormant
components: there is still no Genesis-4 tag/state key, authenticated checkpoint
authority, validator execution or RPC integration, so they cannot publish
finality.
See [MODULAR-EXECUTION.md](MODULAR-EXECUTION.md) for the trust boundary, tested
behavior and remaining L1 integration.

For signed contract deployment and execution, follow the
[developer quickstart](docs/DEVELOPER-QUICKSTART.md):

```sh
cargo +1.94.1 run --locked --example developer_contract
```

The [delivery plan](docs/EVM-DELIVERY-PLAN.md) tracks the remaining node, proving
and native settlement work separately from runnable local developer examples.
The [generic database adapter](docs/DATABASE-EXECUTION.md) exposes the same signed
execution kernel to external storage, including the experimental
[Reth provider integration](integrations/reth-execution/README.md).

## Execution version pins

| dependency | pin | why |
|---|---|---|
| `revm` | **`=41.0.0`** (exact), `default-features = false`, features `c-kzg`, `portable` | The native node and SP1 guest execute the same pinned Cancun transition; any bump is a documented program upgrade. `c-kzg` provides the Cancun point-evaluation precompile; `secp256k1` (C) is not enabled in the portable core (ecrecover uses pure-Rust `k256`), nor `blst`/`tracer`. Default `host-kzg` enables the native backend; `--no-default-features` selects revm 41's built-in pure-Rust arkworks verifier without removing Cancun's precompile. See [KZG backends](docs/KZG-BACKENDS.md). |
| `alloy-consensus` / `alloy-eips` | **`=2.2.0`** / **`=2.2.0`** (exact) | Signed Ethereum envelopes and k256 sender recovery, exclusively at the L2 authorization boundary. |
| `alloy-primitives` | **`=1.6.1`** (exact) | `Address`/`U256`/`B256` are one type family across the crate. |
| `alloy-trie` / `alloy-rlp` | **`=0.9.5`** / **`=0.3.16`** (exact) | Trie node encoders, `HashBuilder`, proofs and RLP: consensus-relevant, pinned like revm. |
| `ruint` | **`=1.20.0`** (exact) | The U256 implementation. A documented program upgrade over the audited 1.19.0 (RUSTSEC-2026-0220, shift overflow flags); revm bounds every EVM shift to < 256, so no executed semantics changed. |
| core toolchain | **`1.94.1`** (`rust-toolchain.toml`), `rust-version = 1.94.1` | Host integrations use their separately pinned toolchains. The SP1 guest uses the exact cross-compiler and artifact hashes in [SP1-TOOLCHAIN.md](docs/SP1-TOOLCHAIN.md); its verification key depends on the compiled program. |
| hardfork | `SpecId::CANCUN` | Cancun at genesis per the design; Prague only via a coordinated, height-gated upgrade. |

`Cargo.lock` is committed and CI builds `--locked` (determinism contract,
design §1). Every dependency is `default-features = false` with the feature
set chosen explicitly in `Cargo.toml`; `cargo deny` (`deny.toml`) bans native
backends and unknown sources.

## What is REAL and tested (`cargo test`)

* **Signed wallet ingress** (`src/transactions.rs`) — bounded canonical decoding
  of protected legacy/EIP-2930/EIP-1559 transactions, chain-ID enforcement and
  low-S ECDSA recovery using pinned Alloy/k256. `execute_signed_block` and
  `verify_signed_batch` recover callers from the original bytes. A portable
  [EIP-1193 wallet adapter](wallets/bloch-l2.mjs) provides network selection and
  wallet signing requests; `node --test wallets/bloch-l2.test.mjs` tests it.

* **`ChainSpec`** (`src/chainspec.rs`) — the design's genesis knobs:
  `chain_id = 700771` (the selected testnet identity, still blocked on public
  registration and a frozen production genesis; see
  [`docs/NETWORK-IDENTITY.md`](docs/NETWORK-IDENTITY.md)), `gas_limit = 30_000_000`, EIP-1559 `elasticity = 2` /
  `denominator = 250`, initial base fee 1 gwei, **block reward = 0**,
  COINBASE = fee-vault address, the supply-ledger and block-info system
  accounts, the EIP-4788 predeploy (canonical bytecode), the L1 supply cap
  (`max_l1_sats` = 100 billion BLCH = 10^19 sats, the most the L2 supply can
  ever reach: 10^29 wei) and the per-deposit gas (`deposit_gas` = 21 000).
  `ChainSpec::validate` rejects every degenerate knob and the executor refuses
  an invalid spec. Includes a tested, total, integer-only EIP-1559
  next-base-fee computation.
* **Exact sats⇄wei scaling** (`src/scale.rs`) — `ATOM_SCALE = 10^10`: u64 L1
  sats (8 decimals) scale exactly to U256 L2 wei (18 decimals); the reverse
  direction fails (never rounds) on non-aligned amounts. 1 BLCH = 10^18 wei.
* **`L2State`** (`src/state.rs`) — a **sealed** account/state layer over
  revm's `CacheDB`/`InMemoryDB` (`db()` to read, `db_mut()` invalidates the
  cached commitment) with **deposit-mint**: credits *exactly*
  `sats_to_wei(l1_sats)`; provenance is a single-variant enum (**bridged BLCH
  only** — no admin mint, no reward, no other asset); deposits must
  **strictly advance a cursor of canonical L1 positions**
  `(l1_height, l1_tx_index, l1_vout)` — the OP-Stack/Arbitrum inbox model —
  so each escrow output mints at most once and replays, duplicates and
  out-of-order derivation are rejected; every deposit and the cumulative
  supply are bounded by the L1 cap. The ledger (total minted wei, cursor,
  total burned wei) is three storage slots of the `SUPPLY_LEDGER` system
  account, and the head-block record plus a 256-entry ring of L2 block
  hashes are storage of the `BLOCK_INFO` system account, so all of it is
  **committed in the state root** and carried by batch witnesses at O(1)
  size whatever the chain's history. One EIP-161 existence predicate is
  shared by the views, the root, the witness and the pruning: touched-empty
  accounts never persist and zero-valued slots are dropped when a block is
  applied, so the live state and the committed root agree account for account.
* **`execute_block`** (`src/executor.rs`) — runs **UNMODIFIED revm** at
  `SpecId::CANCUN`, **atomically and in O(what the block touched)**: the
  block is validated, run on an overlay of the state that holds only the
  accounts it reads or writes, and merged only on success (on any error the
  state is byte-identical to the pre-block state; nothing is cloned). It
  validates the header
  against the committed head record (`number == head + 1`, non-decreasing
  timestamp, `base_fee == next_base_fee(head)`; `BlockContext::next` derives
  a conforming one), defines the L2 block hash (`L2Header::hash`), serves
  `BLOCKHASH` from the committed 256-entry ring of real block hashes, runs
  the EIP-4788 system call at block start (storing the Bloch anchor root),
  accepts only EIP-155-protected transactions of types 0/1/2 (type 3, every
  other type byte, unprotected and foreign-chain transactions are rejected at
  the boundary), applies deposit mints at block start (each metered at
  `deposit_gas` of the block budget, fee-less, so at most
  `gas_limit / deposit_gas` deposits fit and deposit load moves the base fee
  like user load), routes the basefee
  part of what revm actually charged to the `BaseFeeVault` (`0x4200…0019`)
  and the priority fee to the `SequencerFeeVault` (`0x4200…0011`, the block
  beneficiary), reconciles every transaction's balance deltas to measure the
  EIP-6780 burn, and commits the deposit list via `deposits_hash`. Tests
  cover transfers, deploy+call, reverts, fee routing, header rules, block
  hashes, the system call, burns, every error path (state unchanged), replay,
  caps and unsupported types.
* **keccak-256 MPT state root** (`src/stateroot.rs`, `src/mpt.rs`) — a
  real, standard Ethereum keccak-256 hexary Merkle-Patricia trie root over
  the post-execution account trie + per-account storage tries, accounts and
  storage RLP-encoded exactly as Ethereum does; empty accounts (EIP-161) and
  zero slots excluded. The from-scratch reference uses `alloy-trie`'s
  `HashBuilder`; the state keeps an **incremental** owned trie (`Mpt`: cached
  node hashes, only changed paths re-hashed, byte-identical roots *and*
  proofs asserted against `HashBuilder`/`ProofRetainer`), so sealing an
  empty block costs the same against 1k or 1M accounts. Plus
  **`SparseTrieView` / `stateless_new_root`**: the authenticated sparse-trie
  update a stateless guest uses — the multiproof is hash-linked to
  `prev_state_root` node by node, embedded (< 32-byte) children are decoded
  in place, and every malformed or incomplete witness is a `WitnessError`
  (never a panic or a silently wrong root).
* **Stateless proving path** (`src/proving.rs`) — host-side
  `generate_batch_witness` runs the batch **once** on a recording overlay
  (read set and post-state at the same time, the pre-state is never cloned),
  emits existing accounts (with complete non-zero storage) and absent
  addresses, takes the multiproof from the cached trie (a from-scratch pass
  only when the cache is cold), derives the post-state root through the
  guest's own sparse-trie update, and self-verifies by running the guest
  procedure; with the `serde` feature the witness is the round-trip-tested
  host→guest wire format. Guest-side `verify_batch` hydrates and
  verifies the pre-state (inclusion for every account, provable absence for
  every absent address), re-executes with reads outside the witness
  **failing**, derives the change set itself and computes the post-state
  root statelessly. Tests cover honest batches (transfers, contract calls
  that read other accounts, deposits through the ledger) and tampering
  (omitted / injected / stripped / forged inputs are rejected).

## Remaining integration boundaries

`src/stubs.rs` retains the original scaffold interfaces. The implemented Reth
node and SP1 harness live in separate `integrations/` workspaces with their own
dependency graphs and reproduction instructions. Core `cargo test` does not run
those integration suites.

The Reth developer node uses real pool/RPC/storage components and V2 headers
committing signed transactions and receipts. Its funding and block derivation
remain explicitly synthetic. The SP1 guest targets `riscv64im-succinct-zkvm-elf`
and executes `proof_statement::execute_statement` for the compiled synthetic
configuration; an execution proof does not authenticate native/L1 deposits.

Vault addresses remain balance-holding accounts rather than deployed Solidity
withdrawal vaults. Native consensus-enforced escrow, authenticated complete
inbox/source derivation, settlement and replay-safe native payouts remain delivery
gates. See the [current plan](docs/EVM-DELIVERY-PLAN.md) for their status.

## Layout / build

Standalone cargo crate with its own empty `[workspace]` table (the
`crates/bloch-tokens` pattern) so it stays outside the product root workspace
and carries the heavy revm tree independently.

```sh
cargo build --locked
cargo test --locked                                             # unit tests + every audit regression
cargo test --locked --features serde                            # + the witness / snapshot wire-format round trip
cargo test --locked --no-default-features                       # the whole tree (revm, alloy) in no_std + alloc
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
cargo deny check bans sources advisories licenses               # native backends, duplicates, sources, advisories
cargo test --release --test audit_regressions -- --ignored c27  # C27 benchmark at the audit's sizes (160k)
```

CI (`.github/workflows/ci.yml`) runs all of the above with the committed
lockfile and the pinned toolchain.

`publish = false`, version `0.0.0-scaffold`.

## License

Copyright (C) 2026 Bloch Inc.

This project is licensed under the GNU Affero General Public License, version 3 or any later version
(`AGPL-3.0-or-later`): the text is [`LICENSE`](LICENSE), the scope is [`NOTICE`](NOTICE). A file that carries its
own `SPDX-License-Identifier` line is governed by that line; a file without one is covered by `NOTICE`.

The paths below keep other terms. `NOTICE` gives the reason for each; the decision is recorded in
[docs/LICENSING.md](docs/LICENSING.md).

| Path | Licence | Text |
|---|---|---|
| `Cargo.toml` and `src/` (the root crate library) and `integrations/sp1-execution/guest/`: compiled into the proof program, whose identity is fixed outside this repository | MIT OR Apache-2.0 | `LICENSE-MIT`, `LICENSE-APACHE` |
| launch-kit files recorded in `deployment/mainnet/GO-LIVE-PINS.sha256` that carry their own line: `deployment/mainnet/public-rpc/compat/compat.mjs`, `deployment/mainnet/public-rpc/compat/write.mjs`, `deployment/mainnet/public-rpc/l2rpc-gateway.js`, `deployment/mainnet/public-rpc/render.py`, `deployment/mainnet/withdraw/bloch-l2-withdraw.py` | MIT OR Apache-2.0 | `LICENSE-MIT`, `LICENSE-APACHE` |
| the two example contracts written by `deployment/mainnet/public-rpc/compat/foundry.sh` | MIT | `LICENSE-MIT` |
| `integrations/production-entrypoint-api/` (its bytes are recorded in `deployment/workspace-production-node-gap-report.json`) | MIT OR Apache-2.0 | `LICENSE-MIT`, `LICENSE-APACHE` |
| `integrations/reth-execution/src/maintenance/task.rs` and `integrations/reth-execution/reth-snapshot.patch` (derived from Reth) | MIT OR Apache-2.0 | `integrations/reth-execution/third-party/RETH-LICENSE-MIT`, `LICENSE-APACHE` |
| `tests/fixtures/kzg/` (vectors from ethereum/c-kzg-4844) | Apache-2.0 | `tests/fixtures/kzg/LICENSE` |

Versions published earlier under other terms remain available under those terms. Terms other than these are
granted only by Bloch Inc., in writing. No right to use the names, logos or marks of the project is granted.

`deny.toml` still checks the dependency graph of the root crate, which keeps its licence. Find every file that
keeps other terms with `git grep -L 'SPDX-License-Identifier: AGPL' -- $(git grep -l 'SPDX-License-Identifier')`.
