#!/bin/sh
# Builds the programs in bin/. The result depends only on the source and the Go version in
# go.mod's toolchain line, so anyone can rebuild them and compare: CI does so on each push.
set -eu
cd "$(dirname "$0")/.."
out=${1:-bin}
mkdir -p "$out"
one() {
  CGO_ENABLED=0 GOOS=$1 GOARCH=$2 GOFLAGS= GOAMD64=v1 GOARM64=v8.0 \
    go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "$out/$3" ./cmd/omnilog
}
one linux amd64 omnilog-linux-amd64 &
one linux arm64 omnilog-linux-arm64 &
one darwin amd64 omnilog-darwin-amd64 &
one darwin arm64 omnilog-darwin-arm64 &
one windows amd64 omnilog.exe &
wait
