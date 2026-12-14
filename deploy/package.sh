#!/bin/sh
# Run from the repository root with a release binary built on the target Linux ABI.
set -eu
binary=${1:-target/release/fairway}
out=${2:-dist}
[ "$(basename "$binary")" = fairway ] && [ -x "$binary" ]
mkdir -p "$out"
cp deploy/install.sh "$out/"
tar -czf "$out/fairway-linux-x86_64.tar.gz" -C "$(dirname "$(realpath "$binary")")" fairway \
    -C "$(pwd)/deploy" agent.py bootstrap.py fairwayctl fairway-release.service fairway-agent.service fairway-managed.service
(cd "$out" && sha256sum install.sh fairway-linux-x86_64.tar.gz > SHA256SUMS)
