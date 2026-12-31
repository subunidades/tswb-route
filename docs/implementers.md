# Implementer's guide

Prototype: not independently audited, and not ready for sensitive or commercial use.
Design choices and open items are in [decisions.md](decisions.md).

## File format (TSWB v2, little-endian)

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `TSWB` |
| 4 | 2 | version, 2 |
| 6 | 2 | flags: bit 0 zstd; bit 1 delta (rejected for now) |
| 8 | 4 | kind |
| 12 | 8 | bytes that follow the header |
| 20 | 8 | decoded size |
| 28 | 32 | SHA-256 of the decoded payload |

The detached signature is ML-DSA-87 over `"tswb-v2-artifact"`, one zero byte, then the 60-byte header.

## API

Every request needs `Authorization: Bearer <token>`. The server listens on `127.0.0.1:8080`
in plain HTTP, so put a TLS proxy in front.

| Request | Result |
|---|---|
| `POST /v1/jobs` with `Idempotency-Key` (1–255 bytes) and a body up to 1 MiB | 202 `{"job_id": ...}` |
| `GET /v1/jobs/{job_id}` | `status` is `queued`, `failed` or `done` |
| `GET /v1/artifacts/{container_sha256}` | the file; `Range` is supported |

A `done` job also has `container_sha256`, `payload_sha256`, `signature` (hex) and `result_url`.

Errors from the application are `application/problem+json`, with `type` starting
`urn:tswb:problem:`. Statuses: 400, 401, 404, 409 (same key in progress), 413, 422 (key reused
with a different body), 429 (100 jobs already waiting for that subject) and 500. The HTTP library may reject a request itself without that body.

## Route jobs

The body is text. The first line is `source target`; each further line is a two-way road,
`node node base_minutes traffic`. Names are 1 to 32 letters, digits, `_` or `-`. Base minutes are
above 0 and at most 1,000,000, traffic is 0 to 1, and there are at most 10,000 roads.

The signed payload is `{"path":[...],"minutes":m,"request_sha256":"..."}`. Invalid input or no
route gives `failed` for good. After 3 server-side errors a job also shows `failed`, and submitting
the same request again retries it. Finished jobs are deleted 7 days after their last submission
(at the next submission after that).
A signature shows the worker produced the file, not that the prediction is accurate.
After verifying, check that `request_sha256` equals the SHA-256 of the exact body you sent.

## Settings

| Variable | Used by | Meaning |
|---|---|---|
| `TSWB_TOKENS` | server | `token:tenant:subject`, comma separated; tokens of 32+ characters |
| `TSWB_PUBLIC_KEY` | both | raw 2592-byte public key file; the worker refuses a seed that does not match |
| `TSWB_SEED` | worker | raw 32-byte secret seed file |
| `TSWB_DB` | both | SQLite file, default `tswb.db` |

## Passkey approval (test page)

**This has not been tried with a real passkey.** It was tested with a stand-in written in script.
It is separate from TSWB signatures and uses ECDSA P-256 or RSA.

- The challenge is SHA-256 of `"tswb-voice-v1"`, one zero byte, then the WAV file.
- `voice.sig.json` holds `authenticatorData`, `clientDataJSON` and `signature` (base64url).
- `passkey-public.json` holds `publicKey` (base64url SPKI) and `alg` (-7 or -257).

Before relying on it:

- Test on every system and browser you support.
- Link public keys to people yourself. A key sent with a recording proves nothing.
- Use a dedicated domain. Sites on the same origin share saved data and the passkey.
- There is no server nonce or timestamp, so it does not show when approval happened.
- The check runs in the browser. Enforce accounts, permissions and billing on a server.
- It shows that a key holder approved the file, not who is speaking.

