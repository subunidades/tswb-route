#!/usr/bin/env bash
# Builds the decoder for WebAssembly and tests it in Node. Uses Docker if emcc is absent.
# TSWB_WASM_CACHE: where built dependencies are kept. TSWB_WASM_OUT: where to save the build.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cache="${TSWB_WASM_CACHE:-$root/build/wasm-deps}"
out="${TSWB_WASM_OUT:-$root/build/out}"
mkdir -p "$cache" "$out"

if ! command -v emcc >/dev/null; then
  exec docker run --rm -v "$root":/src:ro -v "$cache":/cache -v "$out":/out \
    -e TSWB_WASM_CACHE=/cache -e TSWB_WASM_OUT=/out emscripten/emsdk:4.0.9 bash -ec \
    'cp -r /src /tmp/work && bash /tmp/work/wasm/test.sh'
fi

bash "$root/wasm/deps.sh" "$cache"
work="$(mktemp -d)"
em++ -std=c++20 -Oz -flto -Wall -Wextra -Werror \
  -I"$root/include" -isystem "$cache/include" \
  "$root/src/tswb.cpp" "$root/src/mldsa.cpp" "$root/wasm/bindings.cpp" \
  "$cache/lib/libcrypto.a" "$cache/lib/libzstd.a" -lembind -Wl,--gc-sections \
  -sMODULARIZE=1 -sEXPORT_NAME=createTswb -sENVIRONMENT=web,worker,node \
  -sFILESYSTEM=0 -sDYNAMIC_EXECUTION=0 -sALLOW_MEMORY_GROWTH=1 -sMAXIMUM_MEMORY=256MB -o "$work/tswb.js"

node "$root/wasm/test.cjs" "$work/tswb.js" "$root/tests/vectors"

# Size gate: raise this only on purpose.
max_bytes=900000
size=$(wc -c <"$work/tswb.wasm")
echo "tswb.wasm: $size bytes (limit $max_bytes)"
[ "$size" -le "$max_bytes" ] || { echo "Wasm size gate failed" >&2; exit 1; }

# One content hash covers the loader and module together (design 5.1).
hash=$(cat "$work/tswb.js" "$work/tswb.wasm" | sha256sum | cut -d' ' -f1)
rm -rf "$out/assets" && mkdir -p "$out/assets/$hash"
cp "$work/tswb.js" "$work/tswb.wasm" "$out/assets/$hash/"
printf '{"release":"%s","files":["assets/%s/tswb.js","assets/%s/tswb.wasm"]}\n' \
  "$hash" "$hash" "$hash" >"$out/manifest.json"

# The test page, ready for GitHub Pages.
rm -rf "$out/site" && mkdir -p "$out/site/sample"
cp -r "$out/assets" "$out/site/"
cp "$root/web/app.js" "$root/web/recorder.js" "$root/web/sign.js" "$root/web/style.css" "$out/site/"
sed "s/__RELEASE__/$hash/" "$root/web/index.html" >"$out/site/index.html"
cp "$root"/tests/vectors/{public.bin,zstd.tswb,zstd.sig} "$out/site/sample/"
