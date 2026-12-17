#!/bin/bash
# Seamline: Linux servers (static musl, x86_64 and arm64), QNAP packages and the server archive,
# built in the user's WSL (Ubuntu 22.04; same steps as the server-linux and server-qnap jobs of
# .github/workflows/release.yml: keep them in step). arm64 is cross-built with cargo-zigbuild.
# Usage: tools/local/linux-build.sh <commit> <output dir>
#        tools/local/linux-build.sh archive <commit> <output dir> <Windows server dir> <macOS servers dir>
#   The first builds the servers and QNAP packages and lays the archive out in ~/build/seamline-archive;
#   the second adds the Windows and macOS servers and zips it into <output dir>/dist.
# Repository copy and build cache: ~/build/seamline inside WSL (never cleaned here).
set -euo pipefail
if [ "$1" = archive ]; then
  sha=$2; out=$3; win=$4; mac=$5
  d=$(ls -d "$HOME/build/seamline-archive/Seamline-Server-"*"-${sha:0:7}")
  name=$(basename "$d")
  rm -rf "$d/windows-x64"; mkdir -p "$d/windows-x64"
  install -m 755 "$win/seamline-server.exe" "$d/windows-x64/seamline-server.exe"
  for m in macos-x64 macos-arm64; do
    [ -f "$mac/$m/seamline-server" ] || { echo "missing $mac/$m/seamline-server" >&2; exit 1; }
    rm -rf "$d/$m"; mkdir -p "$d/$m"
    install -m 755 "$mac/$m/seamline-server" "$d/$m/seamline-server"
  done
  rm -f "$HOME/build/seamline-archive/$name.zip"
  (cd "$HOME/build/seamline-archive" && zip -qry "$name.zip" "$name")
  mkdir -p "$out/dist"
  cp "$HOME/build/seamline-archive/$name.zip" "$out/dist/"
  unzip -l "$out/dist/$name.zip" | grep -E "seamline-server|qpkg"
  echo "== OK server archive"
  exit 0
fi
sha=$1; out=$2
. "$HOME/.cargo/env"
repo=$HOME/build/seamline
[ -d "$repo/.git" ] || git clone --quiet https://github.com/matv-studio/Seamline.git "$repo"
cd "$repo"
git fetch --quiet --force --tags origin
git checkout --quiet --force "$sha"
git log -1 --format='%h %s'
ver=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
short=$(git rev-parse --short=7 HEAD)
export CARGO_INCREMENTAL=0 CARGO_TERM_COLOR=never
export CARGO_TERM_PROGRESS_WHEN=always CARGO_TERM_PROGRESS_WIDTH=100

echo "== server x86_64 (musl)"
cargo build --release -p seamline-server --locked --target x86_64-unknown-linux-musl
echo "== server arm64 (musl, zig)"
cargo zigbuild --release -p seamline-server --locked --target aarch64-unknown-linux-musl
work=$(mktemp -d)
mkdir -p "$work/bin"
install -m 755 target/x86_64-unknown-linux-musl/release/seamline-server "$work/bin/seamline-server-x86_64"
install -m 755 target/aarch64-unknown-linux-musl/release/seamline-server "$work/bin/seamline-server-arm_64"
# S-11: no shared library at all (any NAS, any old distribution).
for f in "$work"/bin/seamline-server-*; do
  if readelf -d "$f" | grep -q NEEDED; then echo "$f needs shared libraries"; exit 1; fi
done
file "$work/bin/"*

echo "== QNAP packages"
rm -f dist/*.qpkg
PATH="$PATH:/usr/share/QDK/bin" packaging/qnap/build.sh "$ver" \
  x86_64="$work/bin/seamline-server-x86_64" arm_64="$work/bin/seamline-server-arm_64"
python3 tools/licenses.py -o "$work/THIRD_PARTY_LICENSES.txt" --target x86_64-unknown-linux-musl seamline-server

echo "== server archive (laid out; zipped after the Windows and macOS builds)"
name="Seamline-Server-$ver-$short"
rm -rf "$HOME/build/seamline-archive"
d="$HOME/build/seamline-archive/$name"
mkdir -p "$d/linux-x64" "$d/linux-arm64" "$d/qnap"
install -m 755 "$work/bin/seamline-server-x86_64" "$d/linux-x64/seamline-server"
install -m 755 "$work/bin/seamline-server-arm_64" "$d/linux-arm64/seamline-server"
cp dist/*.qpkg "$d/qnap/"
cp deploy/README.md "$d/README.md"
cp -r deploy "$d/deploy"
cp THIRD_PARTY.md "$work/THIRD_PARTY_LICENSES.txt" "$d/"
echo "== OK Linux"
