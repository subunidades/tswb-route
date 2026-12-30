#include <zstd.h>

#include <cstdio>
#include <string>

#include "tswb/tswb.hpp"

using tswb::Error;
using Buf = std::vector<std::uint8_t>;

static int failures = 0;

static void expect(const char* name, Error got, Error want) {
  if (got == want) return;
  std::printf("FAIL %s: got %d, want %d\n", name, int(got), int(want));
  ++failures;
}

static void set_le(Buf& b, std::size_t at, std::uint64_t v, int n) {
  for (int i = 0; i < n; ++i) b[at + i] = std::uint8_t(v >> (8 * i));
}

int main() {
  const Buf data(100000, 'a');
  const Buf plain = tswb::encode(7, data, false);
  const Buf packed = tswb::encode(7, data, true);

  // Test stand-in for a real signature: the region must equal what was "signed".
  const auto accept = [](const Buf& signed_container) {
    return [want = tswb::signed_region(signed_container)](tswb::Bytes got) {
      return want == Buf(got.begin(), got.end());
    };
  };
  const auto any = [](tswb::Bytes) { return true; };
  const auto run = [&](const Buf& b) { return tswb::decode(b, any).error; };

  for (const Buf* c : {&plain, &packed}) {
    const auto r = tswb::decode(*c, accept(*c));
    expect("round trip", r.error, Error::ok);
    if (r.artifact.kind != 7 || r.artifact.payload != data) expect("content", Error::internal, Error::ok);
  }
  const Buf empty = tswb::encode(1, {}, true);
  expect("empty payload", run(empty), Error::ok);

  Buf b = plain;
  expect("short header", run(Buf(b.begin(), b.begin() + 59)), Error::truncated);
  b[0] = 'X';
  expect("magic", run(b), Error::bad_magic);
  b = plain; b[4] = 3;
  expect("version", run(b), Error::bad_version);
  b = plain; b[6] = 4;
  expect("unknown flag", run(b), Error::bad_flags);
  b = plain; b[6] = 2;
  expect("delta", run(b), Error::unsupported_delta);
  b = plain; set_le(b, 12, ~0ull, 8);
  expect("huge payload_len", run(b), Error::too_large);
  b = plain; set_le(b, 20, ~0ull, 8);
  expect("huge uncompressed_len", run(b), Error::too_large);
  b = plain; b.pop_back();
  expect("truncated payload", run(b), Error::length_mismatch);
  b = plain; b.push_back(0);
  expect("trailing bytes", run(b), Error::length_mismatch);
  b = plain; b.back() ^= 1;
  expect("tampered payload", run(b), Error::bad_digest);
  b = plain; b[8] ^= 1;
  expect("tampered kind", tswb::decode(b, accept(plain)).error, Error::bad_signature);
  expect("no verifier", tswb::decode(plain, {}).error, Error::bad_signature);

  for (std::uint64_t claim : {data.size() - 1, data.size() + 1}) {
    b = packed; set_le(b, 20, claim, 8);
    expect("wrong uncompressed_len", run(b), Error::length_mismatch);
  }

  // A second frame, then a skippable frame, inside payload_len.
  Buf frame(packed.begin() + tswb::kHeaderSize, packed.end());
  const Buf skippable = {0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0};
  for (const Buf* extra : {static_cast<const Buf*>(&frame), &skippable}) {
    b = packed;
    b.insert(b.end(), extra->begin(), extra->end());
    set_le(b, 12, b.size() - tswb::kHeaderSize, 8);
    expect("extra frame", run(b), Error::bad_frame);
  }
  b = packed; b.resize(tswb::kHeaderSize);
  b.insert(b.end(), skippable.begin(), skippable.end());
  set_le(b, 12, skippable.size(), 8);
  expect("skippable only", run(b), Error::bad_frame);

  // Window larger than the decoder allows.
  tswb::Limits small;
  small.max_window_log = 10;
  Buf noisy(200000);
  for (std::size_t i = 0; i < noisy.size(); ++i) noisy[i] = std::uint8_t(i * i >> 3);
  ZSTD_CCtx* cctx = ZSTD_createCCtx();
  ZSTD_CCtx_setParameter(cctx, ZSTD_c_windowLog, 18);
  ZSTD_CCtx_setParameter(cctx, ZSTD_c_contentSizeFlag, 0);
  Buf out(ZSTD_compressBound(noisy.size()));
  ZSTD_inBuffer in{noisy.data(), noisy.size(), 0};
  ZSTD_outBuffer dst{out.data(), out.size(), 0};
  ZSTD_compressStream2(cctx, &dst, &in, ZSTD_e_continue);
  ZSTD_compressStream2(cctx, &dst, &in, ZSTD_e_end);
  ZSTD_freeCCtx(cctx);
  b = tswb::encode(1, noisy, true);
  b.resize(tswb::kHeaderSize);
  b.insert(b.end(), out.begin(), out.begin() + dst.pos);
  set_le(b, 12, dst.pos, 8);
  expect("window limit", tswb::decode(b, any, small).error, Error::bad_frame);
  expect("window ok", run(b), Error::ok);

  std::printf(failures ? "%d FAILED\n" : "ALL TESTS PASSED\n", failures);
  return failures != 0;
}
