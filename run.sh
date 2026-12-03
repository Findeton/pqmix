#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec cargo +1.96.0 run --quiet --frozen --release --features research-replay --bin pqmix-v2 -- "$@"
