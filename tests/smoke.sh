#!/usr/bin/env bash
# Runs the real server and worker binaries and drives them over HTTP. Linux only; uses port 8080.
set -euo pipefail
build="$(cd "${1:-build}" && pwd)"
work="$(mktemp -d)"
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; rm -rf "$work"' EXIT
cd "$work"
fail() { echo "SMOKE FAILED: $*" >&2; exit 1; }

"$build/tswb-worker" keygen seed.key public.bin
token=0123456789abcdef0123456789abcdef
TSWB_PUBLIC_KEY=public.bin TSWB_DB=t.db TSWB_TOKENS="$token:demo:me" "$build/tswb-server" &
pids+=($!)
api=http://127.0.0.1:8080/v1
for _ in $(seq 50); do curl -s -o /dev/null "$api/jobs" && break; sleep 0.2; done
kill -0 "${pids[0]}" 2>/dev/null || fail "server did not start"
"$build/tswb-worker" keygen other.key other.bin
if TSWB_SEED=seed.key TSWB_PUBLIC_KEY=other.bin TSWB_DB=t.db timeout 5 "$build/tswb-worker"; then
  fail "worker accepted a mismatched key"
else
  [ $? = 1 ] || fail "worker ran with a mismatched key"
fi
TSWB_SEED=seed.key TSWB_PUBLIC_KEY=public.bin TSWB_DB=t.db "$build/tswb-worker" &
pids+=($!)

auth="Authorization: Bearer $token"
submit() { curl -sf -H "$auth" -H "Idempotency-Key: $1" --data-binary "$2" "$api/jobs" | cut -d'"' -f4; }
finish() { # job id: prints the final status document
  local body
  for _ in $(seq 50); do
    body="$(curl -sf -H "$auth" "$api/jobs/$1")"
    case "$body" in *'"queued"'*) sleep 0.2 ;; *) echo "$body"; return ;; esac
  done
  fail "job $1 stayed queued"
}

[ "$(curl -s -o /dev/null -w '%{http_code}' "$api/jobs/x")" != 200 ] || fail "open without token"
[ "$(curl -s -o /dev/null -w '%{http_code}' -d x "$api/jobs")" = 401 ] || fail "post without token"

done_body="$(finish "$(submit ok $'A C\nA B 5 0\nB C 5 0\nA C 8 1\n')")"
case "$done_body" in *'"done"'*) ;; *) fail "route job: $done_body" ;; esac
sha="$(sed 's/.*"container_sha256":"\([0-9a-f]*\)".*/\1/' <<<"$done_body")"
curl -sf -H "$auth" -o route.tswb "$api/artifacts/$sha"
[ "$(sha256sum route.tswb | cut -d' ' -f1)" = "$sha" ] || fail "download hash"

bad_body="$(finish "$(submit bad 'not a route')")"
case "$bad_body" in *'"failed"'*) ;; *) fail "bad input: $bad_body" ;; esac
echo "SMOKE TEST PASSED"
