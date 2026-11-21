#!/bin/sh
# Builds the arm64 iOS programs that `ipatool decrypt-bootstrap` and the on-device
# fallback of `ipatool decrypt` push to a jailbroken device, signs them with their
# entitlements, and writes them with SHA256SUMS to crates/ipatool-decrypt/device/:
#
#   credential.ios driver.ios trigger.ios arcade-capture.ios   fairplay-decrypt
#     credential-retrieval (GPL-3.0-or-later) at FP_COMMIT with ipadecrypt's two
#     patches (device/patches/)
#   static-key-table.bin core4-word-table.bin                    data tables, copied
#   ipadecrypt-helper-arm64                                      ipadecrypt helper/*.c (MIT)
#                                                                at IPADECRYPT_COMMIT
#
# This replaces ipadecrypt's Docker toolchains (internal/credmint/toolchain/build.sh,
# helper/build.sh) with a host toolchain: clang with ld64.lld, an iPhoneOS SDK and ldid.
#
# Usage: scripts/build-credential-tools.sh [--check]
#   --check   build into a temporary directory and compare with the committed files
#             (entitlements, platform, imports; the bytes differ between toolchains)
#
# Environment:
#   IOS_SDK             iPhoneOS SDK (default: the iPhoneOS*.sdk of the ios-sys checkout in
#                       ~/.cargo/git/checkouts, as scripts/build-ios.sh's PLAN.md notes use)
#   FAIRPLAY_DECRYPT    a fairplay-decrypt git checkout that has FP_COMMIT (default: clone)
#   IPADECRYPT          an ipadecrypt git checkout that has IPADECRYPT_COMMIT (default: clone)
#   CLANG, LDID         tools (default: clang, ldid)
set -eu

FP_REPO=https://github.com/EthanArbuckle/fairplay-decrypt
FP_COMMIT=d81d98b13656c9dbb340f04dd0838137278f44a5
IPADECRYPT_REPO=https://github.com/londek/ipadecrypt
IPADECRYPT_COMMIT=7c82f86
# ipadecrypt's toolchains target these (credmint/toolchain/Dockerfile, helper/Dockerfile).
CREDENTIAL_MIN_IOS=10.0
HELPER_MIN_IOS=14.0

root="$(cd "$(dirname "$0")/.." && pwd)"
dest="$root/crates/ipatool-decrypt/device"
check=0
[ "${1:-}" = "--check" ] && check=1

CLANG="${CLANG:-clang}"
LDID="${LDID:-ldid}"
if [ -z "${IOS_SDK:-}" ]; then
    IOS_SDK="$(find "$HOME/.cargo/git/checkouts" -maxdepth 5 -type d -name 'iPhoneOS*.sdk' 2>/dev/null | sort -V | tail -n 1)"
fi
[ -d "${IOS_SDK:-}" ] || { echo "no iPhoneOS SDK found; set IOS_SDK" >&2; exit 1; }
sdk_version="$(basename "$IOS_SDK" .sdk | sed 's/^iPhoneOS//')"
for tool in "$CLANG" "$LDID" git; do
    command -v "$tool" >/dev/null 2>&1 || { echo "$tool is required" >&2; exit 1; }
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Exports `path` of `repo` at `commit` into `$work/$name` (from a local checkout when given).
export_tree() {
    name=$1 local_checkout=$2 repo=$3 commit=$4 path=$5
    if [ -z "$local_checkout" ]; then
        git clone --quiet --filter=blob:none "$repo" "$work/$name.git"
        local_checkout="$work/$name.git"
    fi
    mkdir -p "$work/$name"
    git -C "$local_checkout" archive "$commit" "$path" | tar -x -C "$work/$name"
}

export_tree fp "${FAIRPLAY_DECRYPT:-}" "$FP_REPO" "$FP_COMMIT" credential-retrieval
export_tree ipadecrypt "${IPADECRYPT:-}" "$IPADECRYPT_REPO" "$IPADECRYPT_COMMIT" helper
src="$work/fp/credential-retrieval"
for patch in "$dest"/patches/*.patch; do
    (cd "$src" && git apply --check "$patch" && git apply "$patch")
done

out="$dest"
[ "$check" = 1 ] && out="$work/out" && mkdir -p "$out"

# ld64.lld writes LC_VERSION_MIN_IPHONEOS for iOS 10 and LC_BUILD_VERSION for 14, as the
# Docker builds do. clang must find its own resource headers, so no -no-canonical-prefixes.
ios() {
    min=$1; shift
    "$CLANG" -target "arm64-apple-ios$min" -isysroot "$IOS_SDK" -fuse-ld=lld -Wl,-arch,arm64 \
        -Wl,-platform_version,ios,"$min","$sdk_version" -Wno-incompatible-sysroot \
        -Wno-deprecated-declarations -O2 "$@"
}
cstd="-std=c11 -fwrapv -fno-strict-aliasing -Wno-bitwise-op-parentheses -Wno-shift-op-parentheses"

# shellcheck disable=SC2086
ios "$CREDENTIAL_MIN_IOS" $cstd \
    "$src"/credential/credential.c "$src"/credential/observer.c \
    "$src"/credential/finalizer.c "$src"/credential/selector_native.c \
    "$src"/credential/core4_native.c "$src"/credential/core4_digest.c \
    "$src"/credential/core4_aes.c "$src"/credential/core4_finish.c \
    "$src"/credential/core4_contexts.c \
    -framework CoreFoundation -framework IOKit -o "$out/credential.ios"
"$LDID" -S"$src/credential/credential.entitlements.plist" "$out/credential.ios"
ios "$CREDENTIAL_MIN_IOS" "$src/driver/driver.c" -framework IOKit -o "$out/driver.ios"
"$LDID" -S"$src/driver/driver.entitlements.plist" "$out/driver.ios"
ios "$CREDENTIAL_MIN_IOS" -std=c11 "$src/trigger/trigger.c" -o "$out/trigger.ios"
"$LDID" -S"$src/trigger/trigger.entitlements.plist" "$out/trigger.ios"
ios "$CREDENTIAL_MIN_IOS" -std=c11 "$src/arcade-capture/arcade_capture.c" "$src/credential/observer.c" \
    -framework IOKit -o "$out/arcade-capture.ios"
"$LDID" -S"$src/arcade-capture/arcade-capture.entitlements.plist" "$out/arcade-capture.ios"
cp "$src/credential/static-key-table.bin" "$src/credential/core4-word-table.bin" "$out/"

helper="$work/ipadecrypt/helper"
# helper/macho.c uses offsetof without <stddef.h>; the iOS 26.4 SDK headers of the Docker
# build include it transitively, older SDKs do not.
ios "$HELPER_MIN_IOS" -include stddef.h -fno-stack-protector -L"$IOS_SDK/usr/lib" -lz \
    -o "$out/ipadecrypt-helper-arm64" \
    "$helper"/helper.c "$helper"/args.c "$helper"/decrypt.c "$helper"/dump.c \
    "$helper"/dyld_patch.c "$helper"/exc.c "$helper"/fs.c "$helper"/inject.c \
    "$helper"/log.c "$helper"/macho.c "$helper"/spawn.c "$helper"/target.c
"$LDID" -S"$helper/entitlements.plist" "$out/ipadecrypt-helper-arm64"

files="credential.ios driver.ios trigger.ios arcade-capture.ios static-key-table.bin core4-word-table.bin ipadecrypt-helper-arm64"
if [ "$check" = 1 ]; then
    # The committed binaries embed the toolchain's code generation, so compare what the
    # device sees: the data tables byte for byte, the programs' entitlements, platform and
    # imported symbols (the unit tests check entitlements and platform of the committed set).
    status=0
    for f in static-key-table.bin core4-word-table.bin; do
        cmp -s "$out/$f" "$dest/$f" || { echo "differs: $f" >&2; status=1; }
    done
    for f in credential.ios driver.ios trigger.ios arcade-capture.ios ipadecrypt-helper-arm64; do
        if command -v llvm-nm >/dev/null 2>&1 &&
            [ "$(llvm-nm -u "$out/$f" | sort)" != "$(llvm-nm -u "$dest/$f" | sort)" ]; then
            echo "imports differ: $f" >&2; status=1
        fi
        cmp -s "$out/$f" "$dest/$f" || echo "note: $f bytes differ (expected across toolchains)"
    done
    exit $status
fi
(cd "$dest" && sha256sum $files > SHA256SUMS)
echo "ok: $dest"
