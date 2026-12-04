#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ "${1-}" = kem ]; then
    shift
    exec cargo +1.96.0 run --quiet --frozen --release --bin pqmix-kem-cli -- "$@"
fi
exec cargo +1.96.0 run --quiet --frozen --release --features research-replay --bin pqmix-v2 -- "$@"
