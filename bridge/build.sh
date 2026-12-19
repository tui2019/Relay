#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-12.0}"

ARCH_FLAGS=()
if [ "${1:-}" = "--universal" ]; then
  ARCH_FLAGS=(-arch arm64 -arch x86_64)
fi

clang -O2 -fobjc-arc -Wall -Wextra \
  -mmacosx-version-min="$MACOSX_DEPLOYMENT_TARGET" \
  ${ARCH_FLAGS[@]+"${ARCH_FLAGS[@]}"} \
  -framework Foundation \
  -framework CoreBluetooth \
  -framework CoreWLAN \
  -framework Network \
  -framework AppKit \
  RelayBridge.m \
  -o RelayBridge
echo "Built $(pwd)/RelayBridge"
