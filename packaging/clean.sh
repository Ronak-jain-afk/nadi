#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$script_dir"

rm -rf -- src pkg
rm -f -- nadi-*.tar.gz nadi-*.tar.xz nadi-*.tar.zst nadi-*.zip nadi-*.pkg.tar.*
