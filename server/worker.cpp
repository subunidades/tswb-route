#include "worker.hpp"

#include <cstdio>

#include "route.hpp"
#include "tswb/mldsa.hpp"

namespace tswb::server {

bool run_one(Store& store, Bytes seed) {
  const auto job = store.next();
  if (!job) return false;
  try {
    auto route = solve_route(job->payload);
    if (!route) {
      store.fail(job->id);  // bad input fails the same way every time
      return true;
    }
    // Sign which request this answers, so a result cannot pass for another one.
    route->pop_back();  // the closing brace
    *route += ",\"request_sha256\":\"" +
              sha256_hex({reinterpret_cast<const std::uint8_t*>(job->payload.data()),
                          job->payload.size()}) +
              "\"}";
    const Bytes result{reinterpret_cast<const std::uint8_t*>(route->data()), route->size()};
    const auto container = encode(kRouteKind, result, true);
    const auto signature = mldsa87_sign(seed, signed_region(container));
    if (store.complete(job->id, container, signature)) return true;
    std::fprintf(stderr, "job %s was not stored\n", job->id.c_str());
  } catch (const std::exception& e) {
    std::fprintf(stderr, "job %s: %s\n", job->id.c_str(), e.what());
  }
  store.retry(job->id);  // no effect on the queue if another worker completed it
  return false;          // wait before the next try
}

}  // namespace tswb::server
