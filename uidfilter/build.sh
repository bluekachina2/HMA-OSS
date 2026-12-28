#!/usr/bin/env bash
# Builds the flashable module. Needs ANDROID_NDK_HOME or ANDROID_NDK_LATEST_HOME.
set -euo pipefail
cd "$(dirname "$0")"

NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:?set ANDROID_NDK_HOME}}"
BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"

rm -rf build
mkdir -p build/module/zygisk
cp module/module.prop build/module/

build() {
    "$BIN/$1-clang++" -std=c++17 -shared -fPIC -Os -Wall \
        -fno-exceptions -fno-rtti -static-libstdc++ -Wl,--gc-sections -s \
        -o "build/module/zygisk/$2.so" jni/main.cpp -llog
}
build aarch64-linux-android28 arm64-v8a
build armv7a-linux-androideabi28 armeabi-v7a

(cd build/module && zip -qr ../hma-uid-filter.zip .)
echo "Built $(pwd)/build/hma-uid-filter.zip"
