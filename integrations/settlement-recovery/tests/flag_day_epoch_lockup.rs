// SPDX-License-Identifier: AGPL-3.0-or-later
//! The mainnet loader of the follower hands the carried outpoints to the
//! native epoch-lockup rule, as the node does at boot.
//!
//! Why this is a test of its own. The follower replays the native transition.
//! From the lockup gate (epoch 10,440 on mainnet) that transition asks
//! `bloch_pos_committee::lockup` on every spend, and the legacy class of the
//! lockup is a set of 452,726 outpoints the process must have been given.
//! Without it the rule refuses every output in carried form (fail closed):
//! the form of every wallet output. The release built on 2026-12-08 loaded the
//! genesis without that step. Nobody spent a carried-form output for two
//! weeks; the first ordinary wallet transfer (mainnet block 328,372,
//! 2026-12-22) halted every follower with
//! `Transition { block: 328372, reason: "Transfer(0, LockedInput)" }`,
//! on a block the network had accepted and finalized.
//!
//! Checked against the files the native repository ships
//! (`genesis/mainnet.manifest`, `carryover.tsv.gz`), found beside this tree
//! the way the crate's own path dependencies are. One test function on
//! purpose: the installed set lives for the life of the process, so the
//! order of the steps is part of what is checked.

use alloy_primitives::B256;
use bloch_pos_committee::lockup::{self, Lock, MAINNET, MAINNET_NETWORK};
use bloch_settlement_recovery::{
    history::{install_flag_day_epoch_lockup, load_flag_day_manifest},
    mainnet,
};
use std::{fs::File, path::Path, process::Command};

fn carried(key_hash20: [u8; 20]) -> [u8; 32] {
    let mut script = [0u8; 32];
    script[..20].copy_from_slice(&key_hash20);
    script
}

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    let mut out = [0u8; N];
    hex::decode_to_slice(text, &mut out).expect("hex of the right length");
    out
}

#[test]
fn the_mainnet_loader_installs_the_legacy_outpoint_set() {
    let native = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bloch-validator-payout")
        .canonicalize()
        .expect("the native checkout beside this tree");
    let manifest_path = native.join("genesis/mainnet.manifest");
    let tsv = Path::new(env!("CARGO_TARGET_TMPDIR")).join("flag-day-epoch-lockup-carryover.tsv");
    let out = File::create(&tsv).expect("temporary snapshot file");
    let status =
        Command::new("gzip").arg("-dc").arg(native.join("carryover.tsv.gz")).stdout(out).status().expect("gzip runs");
    assert!(status.success(), "gzip failed on the shipped carryover snapshot");

    assert_eq!(mainnet::MAINNET_NETWORK, B256::from(MAINNET_NETWORK), "the follower and the lockup rule name one network");
    let legacy = MAINNET.legacy.expect("mainnet locks the legacy outpoints");

    // The outputs of the wallet transfer in mainnet block 328,372
    // (transaction bf0b6291...): 0 pays the listed founder wallet, 1 is the
    // change, back to the sender. Both in carried form; neither outpoint is
    // a carried one. The input it spent was of the same sender, same form.
    let transfer: [u8; 32] = unhex("bf0b629173485702ba34e04aeaeb6de53071c1e14f9b2360e0da954a12deeec9");
    let sender = carried(unhex("e986db5149cff7499b282a048272a09aff0af4ff"));
    let founder = carried(MAINNET.scripts[1].key_hash20);
    let stranger = carried([0x5C; 20]);

    // Before the loader ran: no set, and the rule fails closed on the
    // carried form. This is the state the 2026-12-08 follower replayed in.
    assert!(!lockup::legacy_outpoints_ready(Some(MAINNET_NETWORK)));
    for script in [&sender, &stranger] {
        assert_eq!(
            lockup::lock_of(Some(MAINNET_NETWORK), &transfer, 1, script),
            Some(Lock::LegacySetUnavailable(legacy.unlock_epoch)),
        );
    }

    let (manifest, _genesis) = load_flag_day_manifest(&manifest_path, Some(&tsv), mainnet::MAINNET_NETWORK, 1_048_576)
        .expect("the shipped mainnet manifest and snapshot load");
    std::fs::remove_file(&tsv).ok();

    // The loader installed the set: exactly the pinned one, and the boot
    // line is the node's, with the gate this build was compiled with.
    assert!(lockup::legacy_outpoints_ready(Some(MAINNET_NETWORK)), "the loader must install the legacy outpoint set");
    assert_eq!(manifest.carryover_entries.len() as u64, legacy.outpoint_count);
    let line = install_flag_day_epoch_lockup(&manifest).expect("idempotent").expect("mainnet has a legacy lockup");
    assert_eq!(line, "epoch lockup: 452726 legacy outpoints in place; the gate binds at epoch 10440");

    // What halted the followers no longer reads as locked: an output in
    // carried form that is not a carried outpoint is free, the sender's
    // change included.
    assert_eq!(lockup::lock_of(Some(MAINNET_NETWORK), &transfer, 1, &sender), None);
    assert_eq!(lockup::lock_of(Some(MAINNET_NETWORK), &transfer, 1, &stranger), None);
    assert_eq!(lockup::lock_of(Some(MAINNET_NETWORK), &[1; 32], 0, &sender), None);

    // And nothing was loosened. Every carried outpoint is still held until
    // the legacy cliff, by outpoint; the listed keys until theirs, on any
    // outpoint; the genesis allocations are not caught.
    for entry in &manifest.carryover_entries {
        assert_eq!(
            lockup::lock_of(Some(MAINNET_NETWORK), &entry.txid, entry.vout, &entry.script_hash),
            Some(Lock::Until(legacy.unlock_epoch)),
        );
        assert_eq!(entry.script_hash[20..], [0u8; 12]);
    }
    let first = &manifest.carryover_entries[0];
    assert_eq!(lockup::lock_of(Some(MAINNET_NETWORK), &first.txid, first.vout + 1, &first.script_hash), None);
    assert_eq!(lockup::lock_of(Some(MAINNET_NETWORK), &transfer, 0, &founder), Some(Lock::Until(32_850)));
    assert_eq!(
        lockup::lock_of(Some(MAINNET_NETWORK), &[1; 32], 0, &carried(MAINNET.scripts[0].key_hash20)),
        Some(Lock::Until(65_790)),
    );
    for allocation in manifest.allocation_outputs() {
        assert_eq!(
            lockup::lock_of(Some(MAINNET_NETWORK), &allocation.txid, allocation.vout, &allocation.script_hash),
            None,
        );
    }
}
