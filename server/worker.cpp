#include "worker.hpp"

#include <cstdio>

#include "route.hpp"
#include "tswb/mldsa.hpp"

namespace tswb::server {

bool run_one(Store& store, Bytes seed) {
  const auto job = store.next();
  if (!job) return false;
  const auto route = solve_route(job->payload);
  if (!route) {
    store.fail(job->id);  // bad input fails the same way every time
    return true;
  }
  const Bytes result{reinterpret_cast<const std::uint8_t*>(route->data()), route->size()};
  const auto container = encode(kRouteKind, result, true);
  const auto signature = mldsa87_sign(seed, signed_region(container));
  if (!store.complete(job->id, container, signature)) {
    std::fprintf(stderr, "job %s failed\n", job->id.c_str());
    store.fail(job->id);  // no effect if another worker already completed it
  }
  return true;
}

}  // namespace tswb::server
