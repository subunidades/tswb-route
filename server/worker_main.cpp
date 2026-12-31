// tswb-worker keygen SEED PUBLIC   write a new test key pair
// tswb-worker                      run jobs; TSWB_SEED=file  TSWB_PUBLIC_KEY=file  TSWB_DB=file
#include <openssl/rand.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>

#include "tswb/mldsa.hpp"
#include "worker.hpp"

namespace {

// Standard C++ only. Never overwrites an existing file.
bool write_new(const char* path, const std::vector<std::uint8_t>& data, bool secret) {
  std::FILE* f = std::fopen(path, "wbx");
  if (!f) return false;
  std::error_code error;
  if (secret)  // owner only, set before the secret is written
    std::filesystem::permissions(path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, error);
  const bool ok = !error && std::fwrite(data.data(), 1, data.size(), f) == data.size();
  return std::fclose(f) == 0 && ok;
}

}  // namespace

int main(int argc, char** argv) {
  using namespace tswb::server;
  if (argc == 4 && std::string(argv[1]) == "keygen") {
    std::vector<std::uint8_t> seed(tswb::kSeedSize);
    if (RAND_bytes(seed.data(), int(seed.size())) != 1 || !write_new(argv[2], seed, true) ||
        !write_new(argv[3], tswb::mldsa87_public_key(seed), false)) {
      std::fputs("keygen failed (do the files already exist?)\n", stderr);
      return 1;
    }
    return 0;
  }
  const char* seed_path = std::getenv("TSWB_SEED");
  std::ifstream file(seed_path ? seed_path : "", std::ios::binary);
  const std::vector<std::uint8_t> seed(std::istreambuf_iterator<char>(file), {});
  if (argc != 1 || seed.size() != tswb::kSeedSize) {
    std::fputs("usage: tswb-worker [keygen SEED PUBLIC]; set TSWB_SEED\n", stderr);
    return 1;
  }
  // Clients verify with the trusted public key, so a seed that does not match it must not sign.
  const char* key_path = std::getenv("TSWB_PUBLIC_KEY");
  std::ifstream key_file(key_path ? key_path : "", std::ios::binary);
  const std::vector<std::uint8_t> trusted(std::istreambuf_iterator<char>(key_file), {});
  if (trusted.size() != tswb::kPublicKeySize || trusted != tswb::mldsa87_public_key(seed)) {
    std::fputs("set TSWB_PUBLIC_KEY to the public key that matches TSWB_SEED\n", stderr);
    return 1;
  }
  const char* db = std::getenv("TSWB_DB");
  Store store(db ? db : "tswb.db", trusted,
              [] { return std::int64_t(std::time(nullptr)); });
  for (;;) {
    try {
      if (run_one(store, seed)) continue;
    } catch (const std::exception& e) {
      std::fprintf(stderr, "worker: %s\n", e.what());
    }
    std::this_thread::sleep_for(std::chrono::seconds(1));
  }
}
