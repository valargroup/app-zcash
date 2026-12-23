#!/usr/bin/env bash
# Fetches the Keystone firmware's key switch crate, which wallet/Cargo.toml takes from build/.
#
# The one change, in firmware.patch, lets a caller read the SigHash that a review computed, which
# the firmware only hands to its own prover. One of the firmware's submodules is private, so cargo
# can't take the crate from git.
set -euo pipefail
exec "$(dirname "$0")/../rt/checkout.sh" keystone3-firmware valargroup/keystone3-firmware \
    3b95bb240d09dc41d8276bb383d4dc5c48e7ba46 wallet/firmware.patch \
    /rust/Cargo.toml /rust/apps/zcash_hw_key
