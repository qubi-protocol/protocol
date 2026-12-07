#!/bin/sh
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
results="$here/../results"
target=${CARGO_TARGET_DIR:-"$here/target"}

for artifact in public.json guest.elf generic-receipt.json grouped-receipt.json; do
    if [ ! -f "$results/$artifact" ]; then
        echo "Missing replay artifact $results/$artifact" >&2
        exit 1
    fi
done

cargo build --locked --release --manifest-path "$here/Cargo.toml" --target-dir "$target" "$@"
QUBI_V14_REPLAY_ELF="$results/guest.elf" node "$here/replay.mjs" \
    "$target/release/qubi-v14-public-replay" "$results"
