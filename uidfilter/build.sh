#!/usr/bin/env bash
# Builds the flashable module. Needs ANDROID_NDK_HOME or ANDROID_NDK_LATEST_HOME.
set -euo pipefail
cd "$(dirname "$0")"

NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:?set ANDROID_NDK_HOME}}"
BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"

rm -rf build
mkdir -p build/module/zygisk
cp module/module.prop build/module/

# Installer files, without which the Magisk app reports "Unzip error"
META=build/module/META-INF/com/google/android
mkdir -p "$META"
echo '#MAGISK' > "$META/updater-script"
cat > "$META/update-binary" <<'SCRIPT'
#!/sbin/sh

umask 022

ui_print() { echo "$1"; }

require_new_magisk() {
  ui_print "Please install Magisk v20.4+!"
  exit 1
}

OUTFD=$2
ZIPFILE=$3

mount /data 2>/dev/null

[ -f /data/adb/magisk/util_functions.sh ] || require_new_magisk
. /data/adb/magisk/util_functions.sh
[ $MAGISK_VER_CODE -lt 20400 ] && require_new_magisk

install_module
exit 0
SCRIPT
chmod 755 "$META/update-binary"

build() {
    "$BIN/$1-clang++" -std=c++17 -shared -fPIC -Os -Wall \
        -fno-exceptions -fno-rtti -static-libstdc++ -Wl,--gc-sections -s \
        -o "build/module/zygisk/$2.so" jni/main.cpp -llog
}
build aarch64-linux-android28 arm64-v8a
build armv7a-linux-androideabi28 armeabi-v7a

(cd build/module && zip -qr ../hma-uid-filter.zip .)
echo "Built $(pwd)/build/hma-uid-filter.zip"
