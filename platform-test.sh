#!/usr/bin/env bash
# Native build and tests on macOS and Windows runners. The Wasm build stays in test.sh.
set -euo pipefail
cd "$(dirname "$0")"
args=()
case "$(uname -s)" in
  Darwin)
    brew install openssl@3 zstd
    args+=("-DOPENSSL_ROOT_DIR=$(brew --prefix openssl@3)" "-DCMAKE_PREFIX_PATH=$(brew --prefix zstd)") ;;
  MINGW* | MSYS*)
    "$VCPKG_INSTALLATION_ROOT/vcpkg" install openssl zstd sqlite3 --triplet x64-windows
    args+=("-DCMAKE_TOOLCHAIN_FILE=$VCPKG_INSTALLATION_ROOT/scripts/buildsystems/vcpkg.cmake"
           "-DVCPKG_TARGET_TRIPLET=x64-windows") ;;
  *) echo "use test.sh on this system" >&2; exit 1 ;;
esac
cmake -S . -B build "${args[@]}"
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
