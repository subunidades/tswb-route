#!/usr/bin/env bash
set -euo pipefail

# ML-DSA needs OpenSSL 3.5. On older systems, run the tests in a Debian container.
if ! printf '#include <openssl/opensslv.h>\n#include <sqlite3.h>\n#if OPENSSL_VERSION_NUMBER < 0x30500000L\n#error old\n#endif\n' |
  g++ -E -x c++ ${OPENSSL_ROOT_DIR:+-I"$OPENSSL_ROOT_DIR/include"} - >/dev/null 2>&1; then
  if [ -n "${TSWB_IN_CONTAINER:-}" ]; then echo "OpenSSL 3.5 or later is required" >&2; exit 1; fi
  exec docker run --rm -e TSWB_IN_CONTAINER=1 -v "$PWD":/src:ro debian:trixie bash -ec '
    apt-get update -qq
    apt-get install -y -qq cmake g++ make libssl-dev libzstd-dev libsqlite3-dev ca-certificates curl >/dev/null
    cp -r /src /tmp/work && rm -rf /tmp/work/build && cd /tmp/work && bash native-test.sh'
fi

cmake -S . -B build -DTSWB_SANITIZE=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
bash tests/smoke.sh build
