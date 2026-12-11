#!/usr/bin/env bash
# Build release archives for the incident branch. Usage: build-fork-release.sh VERSION
set -euo pipefail
ver=${1:?version, e.g. 3.100.1-hcsec.1}
rm -rf dist && mkdir dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os=${target%/*} arch=${target#*/} ext=""
  [[ $os == windows ]] && ext=.exe
  d=dist/trufflehog_${ver}_${os}_${arch}
  mkdir -p "$d"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -X github.com/trufflesecurity/trufflehog/v3/pkg/version.BuildVersion=${ver}" \
    -o "$d/trufflehog$ext" .
  cp LICENSE README.md "$d/"
  if [[ $os == windows ]]; then (cd dist && zip -qr "${d#dist/}.zip" "${d#dist/}"); else tar -C dist -czf "$d.tar.gz" "${d#dist/}"; fi
  rm -rf "$d"
done
(cd dist && sha256sum trufflehog_* > checksums.txt)
ls -la dist
