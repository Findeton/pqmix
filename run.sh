#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ "${1-}" = kem ]; then
    shift
    if [ "$#" -eq 0 ]; then
        set -- demo
    fi
    export GOTOOLCHAIN=local GOPROXY=off
    exec go run . "$@"
fi
exec cargo +1.96.0 run --quiet --frozen --release --features research-replay --bin pqmix-v2 -- "$@"
