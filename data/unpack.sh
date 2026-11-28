#!/usr/bin/env bash
# Reassemble the split archives in data/runs/ and extract them into runs/ (about 10 GB).
# Needs zstd (https://facebook.github.io/zstd/). Usage: bash data/unpack.sh [run ...]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
mkdir -p runs
names=("$@")
if [ ${#names[@]} -eq 0 ]; then
  names=($(ls data/runs/*.tar.zst.part-* | sed -E 's|data/runs/(.*)\.tar\.zst\.part-.*|\1|' | sort -u))
fi
for n in "${names[@]}"; do
  dest=runs
  [ "$n" = "e11_provider_main" ] && dest=runs/e11_provider && mkdir -p "$dest"
  echo "extracting $n -> $dest/"
  cat data/runs/"$n".tar.zst.part-* | zstd -d -q -c | tar -xf - -C "$dest"
done
