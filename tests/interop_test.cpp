// Decodes containers built and signed by Go (see interop/main.go).
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>

#include "tswb/mldsa.hpp"

using Buf = std::vector<std::uint8_t>;

int main(int argc, char** argv) {
  if (argc != 2) return 2;
  const std::string dir = argv[1];
  const auto read = [&](const std::string& name) {
    std::ifstream f(dir + "/" + name, std::ios::binary);
    return Buf(std::istreambuf_iterator<char>(f), {});
  };
  const Buf pub = read("public.bin"), payload = read("payload.bin");
  // Both libraries must derive the same public key from the same seed.
  if (payload.empty() || tswb::mldsa87_public_key(Buf(tswb::kSeedSize, 7)) != pub) {
    std::puts("FAIL public key");
    return 1;
  }
  for (const std::string name : {"plain", "zstd"}) {
    const auto r = tswb::decode(read(name + ".tswb"),
                                tswb::mldsa87_verifier(pub, read(name + ".sig")));
    if (r.error != tswb::Error::ok || r.artifact.kind != 7 || r.artifact.payload != payload) {
      std::printf("FAIL %s: %d\n", name.c_str(), int(r.error));
      return 1;
    }
  }
  std::puts("ALL TESTS PASSED");
}
