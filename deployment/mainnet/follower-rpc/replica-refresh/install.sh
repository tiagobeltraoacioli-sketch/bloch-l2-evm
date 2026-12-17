#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Install (do NOT start) the replica database refresh on a Bloch L2 mainnet follower/RPC host WITHOUT a settler:
# replica_refresh.py and its three units. Run from this directory, as root or as a login user with sudo.
#
# It refuses a settler host (there the RPC serves the sequencer's own database, which nothing may swap), a host
# without the follower/RPC package, the replica user or a served database, a producer other than the pinned one,
# a changed file, and a host where any of the files already exists. Afterwards, by hand:
#
#   sudo systemctl start bloch-l2-mainnet-replica-refresh.service       first run: rebuild and swap, watch it
#   sudo systemctl enable --now bloch-l2-mainnet-replica-refresh.timer
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
OPT=/opt/bloch/l2-mainnet-replica-refresh
SD=/etc/systemd/system
R=/var/lib/bloch-l2-mainnet-replica
U=bloch-l2-mainnet-replica
PRODUCE=/opt/bloch/l2-mainnet-tools/bloch-l2-produce-dev
PRODUCE_SHA256=598873aef6770002297a710387969218dd7d684ea8e9d8bdcf067d43123b37db
UNITS=(bloch-l2-mainnet-replica-refresh.service bloch-l2-mainnet-replica-swap.service bloch-l2-mainnet-replica-refresh.timer)
refuse() { echo "REFUSED: $*" >&2; exit 1; }

sha256sum -c SHA256SUMS
if systemctl cat bloch-l2-mainnet-settler.service >/dev/null 2>&1 || sudo -n test -e /var/lib/bloch-l2-mainnet-settler; then
  refuse "this host has a settler; its RPC serves the sequencer's own database"
fi
systemctl cat bloch-l2-mainnet-follower.service >/dev/null 2>&1 || refuse "bloch-l2-mainnet-follower.service is not installed"
systemctl cat bloch-l2-mainnet-rpc.service >/dev/null 2>&1 || refuse "bloch-l2-mainnet-rpc.service is not installed"
systemctl cat bloch-l2-mainnet-rpc.service | grep -q -- "--data-dir $R/canonical " || refuse "the RPC unit does not serve $R/canonical"
id "$U" >/dev/null 2>&1 || refuse "user $U does not exist"
sudo -n test -d "$R/canonical/db" || refuse "$R/canonical is not a database"
[ "$(sha256sum "$PRODUCE" | cut -c1-64)" = "$PRODUCE_SHA256" ] || refuse "$PRODUCE is not the pinned producer"
grep -q -- "--produce-sha256 $PRODUCE_SHA256\$" bloch-l2-mainnet-replica-refresh.service || refuse "the unit pins another producer"
for f in "$OPT" "${UNITS[@]/#/$SD/}" "$R/refresh"; do
  if sudo -n test -e "$f"; then refuse "$f already exists"; fi
done

sudo -n install -d -o root -g root -m 0755 "$OPT"
sudo -n install -o root -g root -m 0644 replica_refresh.py SHA256SUMS "$OPT/"
sudo -n install -o root -g root -m 0644 "${UNITS[@]}" "$SD/"
sudo -n install -d -o "$U" -g "$U" -m 0750 "$R/refresh"
sudo -n systemctl daemon-reload
echo "== installed"
(cd "$OPT" && sha256sum --ignore-missing -c SHA256SUMS)
(cd "$SD" && sha256sum --ignore-missing -c "$OPT/SHA256SUMS")
systemd-analyze verify "${UNITS[@]/#/$SD/}" 2>&1 | grep -E 'bloch-l2-mainnet-replica' || true
echo "== nothing started, nothing enabled"
systemctl list-unit-files --no-legend 'bloch-l2-mainnet-replica*'
