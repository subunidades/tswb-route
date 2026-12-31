# Decisions and open items

## Choices made where the design was open or changed
- Signatures are ML-DSA-87 (FIPS 204) with an empty context string; the domain tag is in the signed region.
- Signature is detached. The `trailing_sig` flag is rejected as unknown.
- Signed region is `"tswb-v2-artifact\0" || header[0:28] || sha256` (adds a domain tag).
- The signature is verified before decompression (design 2.4 had it after).
- `payload_len` must equal the bytes that follow the header.
- Delta frames are rejected until a patch format and `base_sha256` placement are defined.
  `base_sha256` should also be covered by the signature.

## Still open
- Key IDs, key rotation and where the signing seed is stored.
- Interop covers Go signing and C++/Wasm verification. These are not official NIST vectors.
- Wasm is about 800 KB, mostly dependencies. CI fails above 900,000 bytes.
- Idempotency keys last 24 h. The request hash covers the raw body, not a canonical form.
- An identical request under a new key returns the same job (design 3.2 ledger rule).
- `result_url` needs the bearer token. It is not a separate short-lived signed URL.
- `kind` values (design 6.2). Callers must reject kinds they do not know.
- Real size limits. The defaults in `Limits` are placeholders.

## Worker
- It is a separate process, so the HTTP server never holds the signing seed.
- Bad input is not retried. Server-side errors are tried 3 times; resubmitting queues the job again.
- Each subject may have 100 jobs waiting. Finished jobs are kept 7 days.

## Next
1. Retrain the route model on real travel data.
   Decide where the signing seed lives; a file is for testing only.
2. TLS, real token issuance, rate limits.
3. Remaining release gates and canary rollout (design 5.3, 5.4).
