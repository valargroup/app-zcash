#!/usr/bin/env bash
# Builds the proof app in Ledger's builder image, which needs Docker and nothing else here.
#
#   app/build.sh [flex|stax|apex_p|nanos2] [extra make variables]
set -euo pipefail
cd "$(dirname "$0")"
case "${1:-flex}" in
    nanos2) sdk='$NANOSP_SDK' ;;
    flex) sdk='$FLEX_SDK' ;;
    stax) sdk='$STAX_SDK' ;;
    apex_p) sdk='$APEX_P_SDK' ;;
    *) echo "unknown target $1" >&2; exit 1 ;;
esac
shift || true
docker run --rm -v "$PWD":/app -w /app \
    ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest \
    sh -c "make -j8 BOLOS_SDK=$sdk $*"
