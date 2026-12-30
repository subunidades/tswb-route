#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
bash native-test.sh
bash wasm/test.sh
