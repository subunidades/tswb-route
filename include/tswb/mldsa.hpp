// ML-DSA-87 detached signatures over signed_region(). Needs OpenSSL 3.5 or later.
#pragma once
#include "tswb/tswb.hpp"

namespace tswb {

inline constexpr std::size_t kSeedSize = 32;
inline constexpr std::size_t kPublicKeySize = 2592;
inline constexpr std::size_t kSignatureSize = 4627;

// Both return an empty vector on failure. Keep the seed secret and server-side.
std::vector<std::uint8_t> mldsa87_public_key(Bytes seed);
std::vector<std::uint8_t> mldsa87_sign(Bytes seed, Bytes message);

// The public key must come from a trusted source, never from the artifact's sender.
Verifier mldsa87_verifier(Bytes public_key, Bytes signature);

}  // namespace tswb
