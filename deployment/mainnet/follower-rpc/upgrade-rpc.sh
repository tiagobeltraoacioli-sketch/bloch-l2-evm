#!/bin/bash
# Replace the settled RPC binary of an INSTALLED Bloch L2 mainnet follower/RPC host by the one of release
# bloch-l2-2026-11-25-usertx-native-906336fd (build d566b82: spool files group-readable, F312-5), and restart the
# RPC. install.sh refuses an existing installation; this is the only supported way to move an installed host.
#
#   sudo ./upgrade-rpc.sh --artifacts DIR [--dry-run] [--allow-unsigned]
#   sudo ./upgrade-rpc.sh --rollback [--dry-run]
#
# DIR is the signed release directory (SHA256SUMS, SHA256SUMS.minisig, release.json and the binaries). The
# release signature is checked against the pinned release key and this release's SHA256SUMS hash before anything
# else; --allow-unsigned skips that check, for private rehearsals only.
#
# Only the settled RPC changes between the two releases. The script refuses unless
#   * the installed follower is byte-identical to the new release's follower, and
#   * the installed settled RPC is the previous release's (53e88565...) or already the new one (a resumed run).
# It keeps the previous binary and SHA256SUMS in /opt/bloch/l2-mainnet/previous, swaps the binary with a rename
# (the running process keeps its open file), restarts bloch-l2-mainnet-rpc and waits for eth_chainId 0xab162 on
# the unit's port. If the RPC does not answer in time it puts the previous files back, restarts and exits 1.
# It changes no unit, no drop-in (no-txpool.conf stays as it is), no database, no spool, and never touches the
# follower or the settler. --rollback puts the files of /opt/bloch/l2-mainnet/previous back and restarts.
#
# BLOCH_L2_INSTALL_ROOT (tests only): a fake root that prefixes every system path; systemctl and curl then come
# from the test's PATH.
set -Eeuo pipefail
trap 'echo "upgrade-rpc.sh: FAILED at line $LINENO: $BASH_COMMAND" >&2' ERR
HERE=$(cd "$(dirname "$0")" && pwd)
ART= DRY=0 UNSIGNED=0 ROLLBACK=0
while [ $# -gt 0 ]; do
  case $1 in
    --artifacts) ART=$2; shift 2;; --dry-run) DRY=1; shift;; --allow-unsigned) UNSIGNED=1; shift;;
    --rollback) ROLLBACK=1; shift;;
    *) echo "unknown option $1" >&2; exit 2;;
  esac
done
[ -n "$ART" ] || [ $ROLLBACK = 1 ] || { sed -n 2,23p "$0"; exit 2; }
[ -z "$ART" ] || [ $ROLLBACK = 0 ] || { echo "upgrade-rpc.sh: --rollback takes no --artifacts" >&2; exit 2; }
run() { echo "+ $*"; [ $DRY = 1 ] || "$@"; }
die() { trap - ERR; echo "upgrade-rpc.sh: $*" >&2; exit 1; }
R=${BLOCH_L2_INSTALL_ROOT:-}
OPT=$R/opt/bloch/l2-mainnet
PREV=$OPT/previous
UNIT=bloch-l2-mainnet-rpc
PORT=18955
WAIT_SECONDS=${BLOCH_L2_UPGRADE_WAIT_SECONDS:-90}

# The release this kit installs (the same value as install.sh; tests/test_upgrade_rpc.py compares them) and the
# settled RPC it may replace (release bloch-l2-2026-11-17-launch-native-906336fd, build 3d35a0f).
RELEASE_SHA256SUMS_SHA256=52537d0eeafd01c04c92994a412a1897efc2bc58e3c3f80ba36d1769e4278903
PREVIOUS_RPC_SHA256=53e88565c2a322f369c5f07d01fa00b11e1ef56fdb7b58c9e7af88c685eabb0d

[ "$(id -u)" = 0 ] || [ $DRY = 1 ] || [ -n "$R" ] || die "run as root"
[ -f "$OPT/bloch-l2-settled-rpc" ] && [ -f "$OPT/bloch-l2-native-follower" ] && [ -f "$OPT/SHA256SUMS" ] \
  || die "$OPT is not an installed follower/RPC host (install.sh installs one)"
sha() { sha256sum "$1" | cut -d' ' -f1; }

answers() {  # the RPC answers eth_chainId with the mainnet chain id
  curl -s -m 5 -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' \
    "http://127.0.0.1:$PORT" 2>/dev/null | grep -q '"result":"0xab162"'
}
restart_and_wait() {
  run systemctl restart "$UNIT"
  [ $DRY = 0 ] || return 0
  local waited=0
  until answers; do
    [ "$waited" -lt "$WAIT_SECONDS" ] || return 1
    sleep 2; waited=$((waited + 2))
  done
}
put_back() {  # previous binary and SHA256SUMS, by rename
  run install -m 0755 "$PREV/bloch-l2-settled-rpc" "$OPT/.bloch-l2-settled-rpc.new"
  run mv -f "$OPT/.bloch-l2-settled-rpc.new" "$OPT/bloch-l2-settled-rpc"
  run install -m 0644 "$PREV/SHA256SUMS" "$OPT/SHA256SUMS"
}

if [ $ROLLBACK = 1 ]; then
  [ -f "$PREV/bloch-l2-settled-rpc" ] && [ -f "$PREV/SHA256SUMS" ] || die "$PREV holds no previous settled RPC: nothing to roll back to"
  [ "$(sha "$PREV/bloch-l2-settled-rpc")" = "$PREVIOUS_RPC_SHA256" ] || die "$PREV/bloch-l2-settled-rpc is not the previous release's settled RPC ${PREVIOUS_RPC_SHA256:0:8}…"
  put_back
  restart_and_wait || die "the previous settled RPC is back in place but $UNIT does not answer on port $PORT: read journalctl -u $UNIT"
  echo "rolled back: $OPT/bloch-l2-settled-rpc is ${PREVIOUS_RPC_SHA256:0:8}… again"
  exit 0
fi

# 0. Release signature and every SHA256SUMS line.
if [ $UNSIGNED = 1 ]; then
  echo "WARNING: --allow-unsigned: the release signature is NOT checked (private rehearsals only)" >&2
else
  python3 -I "$HERE/../verify_release_signature.py" --release-dir "$ART" --expect-sha256 "$RELEASE_SHA256SUMS_SHA256" \
    || die "release signature check failed: $ART needs the owner's SHA256SUMS.minisig over release ${RELEASE_SHA256SUMS_SHA256:0:8}… (docs/RELEASE-SIGNING.md)"
fi
WANT_FOLLOWER=$(awk '$2 == "bloch-l2-native-follower" {print $1}' "$ART/SHA256SUMS")
WANT_RPC=$(awk '$2 == "bloch-l2-settled-rpc" {print $1}' "$ART/SHA256SUMS")
[[ $WANT_FOLLOWER$WANT_RPC =~ ^[0-9a-f]{128}$ ]] || die "$ART/SHA256SUMS has no line for the follower or the settled RPC"
(cd "$ART" && sha256sum -c --strict --quiet SHA256SUMS) || die "the files in $ART do not match its SHA256SUMS"

# 1. What is installed must be what this upgrade was built for.
HAVE_FOLLOWER=$(sha "$OPT/bloch-l2-native-follower")
HAVE_RPC=$(sha "$OPT/bloch-l2-settled-rpc")
[ "$HAVE_FOLLOWER" = "$WANT_FOLLOWER" ] \
  || die "the installed follower ${HAVE_FOLLOWER:0:8}… is not this release's ${WANT_FOLLOWER:0:8}…: this script replaces the settled RPC only"
if [ "$HAVE_RPC" = "$WANT_RPC" ]; then
  cmp -s "$ART/SHA256SUMS" "$OPT/SHA256SUMS" || run install -m 0644 "$ART/SHA256SUMS" "$OPT/SHA256SUMS"
  echo "already upgraded: $OPT/bloch-l2-settled-rpc is ${WANT_RPC:0:8}…"
  exit 0
fi
[ "$HAVE_RPC" = "$PREVIOUS_RPC_SHA256" ] \
  || die "the installed settled RPC ${HAVE_RPC:0:8}… is neither the previous release's ${PREVIOUS_RPC_SHA256:0:8}… nor this release's ${WANT_RPC:0:8}…"

# 2. Keep the previous files, then swap by rename.
run install -d -m 0755 "$PREV"
run install -m 0755 "$OPT/bloch-l2-settled-rpc" "$PREV/bloch-l2-settled-rpc"
run install -m 0644 "$OPT/SHA256SUMS" "$PREV/SHA256SUMS"
run install -m 0755 "$ART/bloch-l2-settled-rpc" "$OPT/.bloch-l2-settled-rpc.new"
if [ $DRY = 0 ]; then
  [ "$(sha "$OPT/.bloch-l2-settled-rpc.new")" = "$WANT_RPC" ] \
    || { rm -f "$OPT/.bloch-l2-settled-rpc.new"; die "the copy in $OPT is not the file that was checked in $ART (changed during the upgrade?)"; }
  [ "$(sha "$PREV/bloch-l2-settled-rpc")" = "$PREVIOUS_RPC_SHA256" ] \
    || { rm -f "$OPT/.bloch-l2-settled-rpc.new"; die "the kept copy in $PREV is not the previous settled RPC"; }
fi
run mv -f "$OPT/.bloch-l2-settled-rpc.new" "$OPT/bloch-l2-settled-rpc"
run install -m 0644 "$ART/SHA256SUMS" "$OPT/SHA256SUMS"

# 3. Restart and wait; on failure put the previous files back.
if ! restart_and_wait; then
  echo "upgrade-rpc.sh: $UNIT did not answer eth_chainId 0xab162 on port $PORT within ${WAIT_SECONDS}s: putting the previous settled RPC back" >&2
  put_back
  restart_and_wait || die "ROLLED BACK, and $UNIT still does not answer: read journalctl -u $UNIT"
  die "ROLLED BACK to ${PREVIOUS_RPC_SHA256:0:8}…; the RPC answers again. Read journalctl -u $UNIT for why the new binary did not start"
fi
[ $DRY = 0 ] || { echo "dry run: nothing was changed; the lines above are what a real run does"; exit 0; }
echo "upgraded: $OPT/bloch-l2-settled-rpc is ${WANT_RPC:0:8}… (previous ${PREVIOUS_RPC_SHA256:0:8}… kept in $PREV); $UNIT answers on port $PORT"
