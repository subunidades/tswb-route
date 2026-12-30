#include "tswb/tswb.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>

#include <algorithm>
#include <cstring>
#include <memory>

namespace tswb {
namespace {

constexpr char kMagic[4] = {'T', 'S', 'W', 'B'};
constexpr char kDomain[] = "tswb-v2-artifact";  // the trailing NUL is signed too

std::uint64_t get_le(const std::uint8_t* p, int n) {
  std::uint64_t v = 0;
  for (int i = 0; i < n; ++i) v |= std::uint64_t{p[i]} << (8 * i);
  return v;
}

void put_le(std::vector<std::uint8_t>& out, std::uint64_t v, int n) {
  for (int i = 0; i < n; ++i) out.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}

bool sha256(Bytes data, Digest& out) {
  unsigned len = 0;
  return EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_sha256(), nullptr) == 1 &&
         len == out.size();
}

// Accepts exactly one ordinary frame that fills the payload and yields `size` bytes.
Error inflate(Bytes in, std::uint64_t size, int window_log, std::vector<std::uint8_t>& out) {
  if (in.size() < 4 || get_le(in.data(), 4) != ZSTD_MAGICNUMBER) return Error::bad_frame;
  const std::size_t frame = ZSTD_findFrameCompressedSize(in.data(), in.size());
  if (ZSTD_isError(frame) || frame != in.size()) return Error::bad_frame;

  std::unique_ptr<ZSTD_DCtx, decltype(&ZSTD_freeDCtx)> ctx(ZSTD_createDCtx(), &ZSTD_freeDCtx);
  if (!ctx || ZSTD_isError(ZSTD_DCtx_setParameter(ctx.get(), ZSTD_d_windowLogMax, window_log)))
    return Error::internal;

  // One spare byte reveals a frame that produces more than it claimed.
  out.resize(static_cast<std::size_t>(size) + 1);
  ZSTD_inBuffer src{in.data(), in.size(), 0};
  ZSTD_outBuffer dst{out.data(), out.size(), 0};
  for (;;) {
    const std::size_t before_in = src.pos, before_out = dst.pos;
    const std::size_t rc = ZSTD_decompressStream(ctx.get(), &dst, &src);
    if (ZSTD_isError(rc)) return Error::bad_frame;
    if (dst.pos > size) return Error::length_mismatch;
    if (rc == 0) break;
    if (src.pos == before_in && dst.pos == before_out) return Error::bad_frame;
  }
  if (dst.pos != size) return Error::length_mismatch;
  out.resize(dst.pos);
  return Error::ok;
}

}  // namespace

std::vector<std::uint8_t> signed_region(Bytes header) {
  if (header.size() < kHeaderSize) return {};
  std::vector<std::uint8_t> r(kDomain, kDomain + sizeof(kDomain));
  r.insert(r.end(), header.begin(), header.begin() + 28);
  r.insert(r.end(), header.begin() + 28, header.begin() + kHeaderSize);
  return r;
}

std::vector<std::uint8_t> encode(std::uint32_t kind, Bytes payload, bool compress) {
  Digest digest;
  if (!sha256(payload, digest)) return {};
  std::vector<std::uint8_t> body(payload.begin(), payload.end());
  if (compress) {
    body.resize(ZSTD_compressBound(payload.size()));
    const std::size_t n =
        ZSTD_compress(body.data(), body.size(), payload.data(), payload.size(), 3);
    if (ZSTD_isError(n)) return {};
    body.resize(n);
  }
  std::vector<std::uint8_t> out(kMagic, kMagic + 4);
  put_le(out, kVersion, 2);
  put_le(out, compress ? kFlagZstd : 0, 2);
  put_le(out, kind, 4);
  put_le(out, body.size(), 8);
  put_le(out, payload.size(), 8);
  out.insert(out.end(), digest.begin(), digest.end());
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

Result decode(Bytes input, const Verifier& verify, const Limits& limits) {
  const auto fail = [](Error e) { return Result{e, {}}; };
  if (input.size() < kHeaderSize) return fail(Error::truncated);
  const std::uint8_t* h = input.data();
  if (std::memcmp(h, kMagic, 4) != 0) return fail(Error::bad_magic);
  if (get_le(h + 4, 2) != kVersion) return fail(Error::bad_version);
  const auto flags = static_cast<std::uint16_t>(get_le(h + 6, 2));
  if (flags & ~(kFlagZstd | kFlagDelta)) return fail(Error::bad_flags);
  if (flags & kFlagDelta) return fail(Error::unsupported_delta);

  const std::uint64_t wire = get_le(h + 12, 8), size = get_le(h + 20, 8);
  if (wire > limits.max_payload || size > limits.max_uncompressed || size >= SIZE_MAX)
    return fail(Error::too_large);
  if (wire != input.size() - kHeaderSize) return fail(Error::length_mismatch);
  if (!(flags & kFlagZstd) && wire != size) return fail(Error::length_mismatch);

  // Authenticate before the decompressor sees any payload byte.
  if (!verify || !verify(signed_region(input.first(kHeaderSize))))
    return fail(Error::bad_signature);

  const Bytes body = input.subspan(kHeaderSize);
  std::vector<std::uint8_t> out;
  if (flags & kFlagZstd) {
    if (const Error e = inflate(body, size, limits.max_window_log, out); e != Error::ok)
      return fail(e);
  } else {
    out.assign(body.begin(), body.end());
  }

  Digest digest;
  if (!sha256(out, digest)) return fail(Error::internal);
  if (CRYPTO_memcmp(digest.data(), h + 28, digest.size()) != 0) return fail(Error::bad_digest);
  return {Error::ok, {static_cast<std::uint32_t>(get_le(h + 8, 4)), std::move(out)}};
}

}  // namespace tswb
