// Prototype API server. Plain HTTP on loopback: put a TLS proxy in front of it.
// TSWB_TOKENS="token:tenant:subject,..."  TSWB_PUBLIC_KEY=file  TSWB_DB=file
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iterator>
#include <sstream>

#include "http.hpp"
#include "tswb/mldsa.hpp"

int main() {
  using namespace tswb::server;
  const auto env = [](const char* name) {
    const char* v = std::getenv(name);
    return std::string(v ? v : "");
  };
  std::map<std::string, Principal> tokens;
  std::stringstream list(env("TSWB_TOKENS"));
  for (std::string item; std::getline(list, item, ',');) {
    std::stringstream parts(item);
    std::string token, tenant, subject;
    std::getline(parts, token, ':');
    std::getline(parts, tenant, ':');
    std::getline(parts, subject);
    if (token.size() < 32 || tenant.empty() || subject.empty()) {
      std::fputs("each token needs 32+ characters, a tenant and a subject\n", stderr);
      return 1;
    }
    tokens[sha256_hex({reinterpret_cast<const std::uint8_t*>(token.data()), token.size()})] = {tenant, subject};
  }
  std::ifstream key_file(env("TSWB_PUBLIC_KEY"), std::ios::binary);
  std::vector<std::uint8_t> key(std::istreambuf_iterator<char>(key_file), {});
  if (tokens.empty() || key.size() != tswb::kPublicKeySize) {
    std::fputs("set TSWB_TOKENS and TSWB_PUBLIC_KEY\n", stderr);
    return 1;
  }
  Store store(env("TSWB_DB").empty() ? "tswb.db" : env("TSWB_DB"), key,
              [] { return std::int64_t(std::time(nullptr)); });
  httplib::Server http;
  add_routes(http, store, tokens);
  std::puts("listening on 127.0.0.1:8080");
  return http.listen("127.0.0.1", 8080) ? 0 : 1;
}
