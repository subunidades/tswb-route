#include "tswb/mldsa.hpp"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <memory>

namespace tswb {
namespace {

using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using KeyCtx = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using MdCtx = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

constexpr char kAlgorithm[] = "ML-DSA-87";

Key private_key(Bytes seed) {
  EVP_PKEY* key = nullptr;
  if (seed.size() == kSeedSize) {
    KeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, kAlgorithm, nullptr), &EVP_PKEY_CTX_free);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED,
                                          const_cast<std::uint8_t*>(seed.data()), seed.size()),
        OSSL_PARAM_construct_end()};
    if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_KEYPAIR, params) != 1)
      key = nullptr;
  }
  return Key(key, &EVP_PKEY_free);
}

}  // namespace

std::vector<std::uint8_t> mldsa87_public_key(Bytes seed) {
  const Key key = private_key(seed);
  std::vector<std::uint8_t> out(kPublicKeySize);
  std::size_t len = out.size();
  if (!key || EVP_PKEY_get_raw_public_key(key.get(), out.data(), &len) != 1 || len != out.size())
    return {};
  return out;
}

std::vector<std::uint8_t> mldsa87_sign(Bytes seed, Bytes message) {
  const Key key = private_key(seed);
  MdCtx ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
  std::vector<std::uint8_t> out(kSignatureSize);
  std::size_t len = out.size();
  if (!key || !ctx ||
      EVP_DigestSignInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, key.get(), nullptr) != 1 ||
      EVP_DigestSign(ctx.get(), out.data(), &len, message.data(), message.size()) != 1 ||
      len != out.size())
    return {};
  return out;
}

Verifier mldsa87_verifier(Bytes public_key, Bytes signature) {
  return [pub = std::vector<std::uint8_t>(public_key.begin(), public_key.end()),
          sig = std::vector<std::uint8_t>(signature.begin(), signature.end())](Bytes message) {
    if (pub.size() != kPublicKeySize || sig.size() != kSignatureSize) return false;
    const Key key(EVP_PKEY_new_raw_public_key_ex(nullptr, kAlgorithm, nullptr, pub.data(),
                                                 pub.size()),
                  &EVP_PKEY_free);
    MdCtx ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    return key && ctx &&
           EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, key.get(),
                                   nullptr) == 1 &&
           EVP_DigestVerify(ctx.get(), sig.data(), sig.size(), message.data(), message.size()) == 1;
  };
}

}  // namespace tswb
