#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
work="$root/target/kem-tools"
rev=5a1a854b0dc9f2141bdc771c555ee60c37950183
src="$work/liboqs"
build="$work/build"
prefix="$work/install"
mkdir -p "$work"
if [ ! -d "$src/.git" ]; then
    git init -q "$src"
fi
if ! git -C "$src" cat-file -e "$rev^{commit}" 2>/dev/null; then
    git -C "$src" fetch -q --depth=1 https://github.com/open-quantum-safe/liboqs.git "$rev"
fi
if [ "$(git -C "$src" rev-parse --verify HEAD 2>/dev/null || true)" != "$rev" ]; then
    git -C "$src" checkout -q --detach "$rev"
fi
test -z "$(git -C "$src" status --porcelain --untracked-files=all)"
cmake -S "$src" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$prefix" -DBUILD_SHARED_LIBS=OFF -DOQS_BUILD_ONLY_LIB=ON \
    -DOQS_USE_OPENSSL=OFF '-DOQS_MINIMAL_BUILD=KEM_frodokem_1344_shake;KEM_hqc_5'
cmake --build "$build" --parallel 2
cmake --install "$build"
export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig:$prefix/lib64/pkgconfig"
export PKG_CONFIG_PATH="$PKG_CONFIG_LIBDIR"
export GOTOOLCHAIN=local GOPROXY=off
go build -trimpath -tags oqs -o "$work/pqmix-kem" .
printf '%s\n' "$work/pqmix-kem"
