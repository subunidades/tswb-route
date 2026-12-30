# tswb-route

Predicts travel times, finds the fastest route and returns it as a signed file.

It combines two projects: [tswb](https://github.com/subunidades/tswb) (signed container, API and
worker) and [Shortest-Path-with-ML](https://github.com/subunits/Shortest-Path-with-ML) (regression
plus Dijkstra).

**Prototype only.** It is not independently audited, and the model is trained on synthetic data.

## How it works

1. A client posts roads and traffic to `POST /v1/jobs` with a bearer token.
2. `tswb-worker` predicts each road's travel time and runs Dijkstra's algorithm.
3. The route is packed as a TSWB v2 file with a detached ML-DSA-87 signature.
4. The client downloads it and verifies it with a public key it already trusts.

## Build and test

Needs CMake, a C++20 compiler, OpenSSL 3.5 or later, zstd, SQLite and curl.

    bash test.sh        # native tests, smoke test and Wasm build (uses Docker where needed)

## Try it (Linux, after building)

    build/tswb-worker keygen seed.key public.bin     # throwaway test key
    export TSWB_DB=tswb.db TSWB_PUBLIC_KEY=public.bin
    export TOKEN="$(openssl rand -hex 32)"
    TSWB_TOKENS="$TOKEN:demo:me" build/tswb-server &
    TSWB_SEED=seed.key build/tswb-worker &
    curl -H "Authorization: Bearer $TOKEN" -H "Idempotency-Key: 1" \
      --data-binary $'A E\nA B 5 0.2\nB D 6 0.1\nD E 4 0.9\n' localhost:8080/v1/jobs

The first line is `source target`. Each further line is `node node base_minutes traffic`.
The full format and API are in the [implementer's guide](docs/implementers.md).

## Layout

| Path | Contents |
|---|---|
| `include/`, `src/` | Container format and signatures |
| `server/` | API, job store, worker and route solver |
| `ml/` | Model training and the original demo notebook |
| `wasm/`, `web/` | Browser decoder and test page |
| `tests/` | Unit, API, smoke, model and notebook checks |

## Publishing changes

Zip the project inside a top folder named `tswb-route`, name it `tswb-route.zip` and upload it to
the repository root. The workflow tests it, then unpacks and commits it. Files are added or
replaced, never deleted. Edit `.github/workflows/unpack.yml` directly on GitHub.

To publish the test page, set **Settings → Pages → Source** to **GitHub Actions** and add a
repository variable `PAGES` with the value `true`.

## Limits

- TLS, real token issuance and rate limits are not included.
- The signing seed is a file, which is suitable for testing only.
- A signature shows the worker made the file, not that the route is accurate, and it does not
  bind the result to the request.

License: Apache 2.0.
