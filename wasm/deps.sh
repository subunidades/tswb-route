#!/usr/bin/env bash
# Builds OpenSSL and zstd for WebAssembly into $1. Skipped if already built (or cached).
set -euo pipefail
out="$1"
[ -f "$out/done" ] && exit 0
work="$(mktemp -d)" && cd "$work"
jobs="$(nproc)"

# Dependencies are pinned by commit, so a moved tag cannot change the build.
fetch() { # directory url tag commit
  git clone -q --depth 1 --branch "$3" "$2" "$1"
  [ "$(git -C "$1" rev-parse HEAD)" = "$4" ] || { echo "$1: unexpected commit" >&2; exit 1; }
}
fetch openssl https://github.com/openssl/openssl.git openssl-3.5.4 c1eeb9406b6142148f267594197d853403d10208
fetch zstd https://github.com/facebook/zstd.git v1.5.7 f8745da6ff1ad1e7bab384bd1f9d742439278e99

(cd openssl
   emconfigure ./Configure linux-generic32 no-asm no-threads no-shared no-dso no-engine \
     no-module no-tests no-apps no-docs no-sock no-ui-console no-autoload-config \
     --cross-compile-prefix= \
     no-ssl no-tls no-dtls no-quic no-ec no-ecx no-dsa no-dh no-sm2 no-sm3 no-sm4 no-aria no-bf \
     no-camellia no-cast no-cmac no-des no-idea no-md4 no-rc2 no-rc4 no-seed no-siphash no-whirlpool \
     no-ml-kem no-slh-dsa no-cms no-cmp no-ocsp no-ct no-ts no-srp no-legacy no-deprecated no-http \
     no-chacha no-poly1305 no-ocb no-siv no-gost no-scrypt no-rmd160 no-mdc2 no-blake2 \
     -Oz -ffunction-sections -fdata-sections >/dev/null
   emmake make -j"$jobs" build_generated libcrypto.a >../openssl.log 2>&1) ||
    { tail -30 openssl.log; exit 1; }

mkdir -p zobj
for f in zstd/lib/{common,compress,decompress}/*.c; do
  emcc -Oz -ffunction-sections -fdata-sections -DZSTD_DISABLE_ASM -Izstd/lib -Izstd/lib/common -c "$f" -o "zobj/$(basename "${f%.c}").o"
done
emar rcs libzstd.a zobj/*.o

mkdir -p "$out/lib" "$out/include"
cp openssl/libcrypto.a libzstd.a "$out/lib/"
cp -r openssl/include/openssl zstd/lib/zstd.h zstd/lib/zstd_errors.h "$out/include/"
touch "$out/done"
