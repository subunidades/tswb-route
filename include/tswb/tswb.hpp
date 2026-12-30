// TSWB v2 container: one in-memory artifact with a detached signature.
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <vector>

namespace tswb {

inline constexpr std::size_t kHeaderSize = 60;
inline constexpr std::uint16_t kVersion = 2;
inline constexpr std::uint16_t kFlagZstd = 1u << 0;
inline constexpr std::uint16_t kFlagDelta = 1u << 1;  // reserved until a patch format exists

using Bytes = std::span<const std::uint8_t>;
using Digest = std::array<std::uint8_t, 32>;

enum class Error {
  ok, truncated, bad_magic, bad_version, bad_flags, unsupported_delta,
  too_large, length_mismatch, bad_signature, bad_frame, bad_digest, internal
};

struct Limits {
  std::uint64_t max_payload = 16u << 20;       // bytes on the wire
  std::uint64_t max_uncompressed = 64u << 20;  // decoded bytes
  int max_window_log = 23;                     // 8 MiB zstd window
};

// Checks a detached signature over signed_region. The scheme is the caller's choice.
using Verifier = std::function<bool(Bytes signed_region)>;

struct Artifact {
  std::uint32_t kind = 0;
  std::vector<std::uint8_t> payload;
};

struct Result {
  Error error = Error::internal;
  Artifact artifact;  // filled only when error == Error::ok
};

// Domain tag || header[0:28] || sha256.
std::vector<std::uint8_t> signed_region(Bytes header);

// Builds an unsigned container. Sign signed_region() of the result separately.
// Returns an empty vector on failure.
std::vector<std::uint8_t> encode(std::uint32_t kind, Bytes payload, bool compress);

Result decode(Bytes input, const Verifier& verify, const Limits& limits = {});

}  // namespace tswb
