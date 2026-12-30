// Browser entry point. Only decoding is exported: no signing and no seeds.
#include <emscripten/bind.h>
#include <emscripten/val.h>

#include "tswb/mldsa.hpp"

using emscripten::val;

namespace {

const char* name(tswb::Error e) {
  static const char* const names[] = {
      "ok", "truncated", "bad_magic", "bad_version", "bad_flags", "unsupported_delta",
      "too_large", "length_mismatch", "bad_signature", "bad_frame", "bad_digest", "internal"};
  return names[static_cast<int>(e)];
}

std::vector<std::uint8_t> copy_in(const val& a) {
  return emscripten::convertJSArrayToNumberVector<std::uint8_t>(a);
}

// public_key must be pinned by the application, not fetched beside the artifact.
val decode(val input, val public_key, val signature) {
  val out = val::object();
  const tswb::Limits limits;
  // Check sizes before copying anything into Wasm memory.
  if (input["length"].as<double>() > double(tswb::kHeaderSize + limits.max_payload)) {
    out.set("error", std::string("too_large"));
    return out;
  }
  if (public_key["length"].as<double>() != double(tswb::kPublicKeySize) ||
      signature["length"].as<double>() != double(tswb::kSignatureSize)) {
    out.set("error", std::string("bad_signature"));
    return out;
  }
  const auto r = tswb::decode(
      copy_in(input), tswb::mldsa87_verifier(copy_in(public_key), copy_in(signature)), limits);
  out.set("error", std::string(name(r.error)));
  if (r.error == tswb::Error::ok) {
    out.set("kind", r.artifact.kind);
    // Copies out of Wasm memory, so the result stays valid after this call.
    out.set("payload", val::global("Uint8Array").new_(val(emscripten::typed_memory_view(
                           r.artifact.payload.size(), r.artifact.payload.data()))));
  }
  return out;
}

}  // namespace

EMSCRIPTEN_BINDINGS(tswb) { emscripten::function("decode", &decode); }
