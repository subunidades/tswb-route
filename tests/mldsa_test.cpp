#include <cstdio>

#include "tswb/mldsa.hpp"

using tswb::Error;
using Buf = std::vector<std::uint8_t>;

static int failures = 0;

static void check(const char* name, bool ok) {
  if (ok) return;
  std::printf("FAIL %s\n", name);
  ++failures;
}

int main() {
  const Buf seed(tswb::kSeedSize, 1), other(tswb::kSeedSize, 2);
  const Buf pub = tswb::mldsa87_public_key(seed);
  const Buf data(1000, 'x');
  const Buf box = tswb::encode(7, data, true);
  const Buf sig = tswb::mldsa87_sign(seed, tswb::signed_region(box));
  check("key size", pub.size() == tswb::kPublicKeySize);
  check("signature size", sig.size() == tswb::kSignatureSize);

  const auto run = [](const Buf& b, const Buf& key, const Buf& s) {
    return tswb::decode(b, tswb::mldsa87_verifier(key, s)).error;
  };
  check("valid", run(box, pub, sig) == Error::ok);
  check("wrong key", run(box, tswb::mldsa87_public_key(other), sig) == Error::bad_signature);

  Buf bad = sig;
  bad[100] ^= 1;
  check("tampered signature", run(box, pub, bad) == Error::bad_signature);
  check("short signature", run(box, pub, Buf(sig.begin(), sig.end() - 1)) == Error::bad_signature);
  check("no signature", run(box, pub, {}) == Error::bad_signature);
  check("bad key length", run(box, Buf(10), sig) == Error::bad_signature);

  Buf changed = box;
  changed[8] ^= 1;  // kind
  check("tampered header", run(changed, pub, sig) == Error::bad_signature);
  // A valid signature for one artifact must not cover another.
  check("swapped artifact", run(tswb::encode(7, Buf(1000, 'y'), true), pub, sig) == Error::bad_signature);

  check("bad seed", tswb::mldsa87_public_key(Buf(31)).empty() && tswb::mldsa87_sign(Buf(31), data).empty());

  std::printf(failures ? "%d FAILED\n" : "ALL TESTS PASSED\n", failures);
  return failures != 0;
}
