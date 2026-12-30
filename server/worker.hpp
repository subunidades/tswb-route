#pragma once
#include "store.hpp"

namespace tswb::server {

inline constexpr std::uint32_t kRouteKind = 2;

// Runs the oldest queued job. Returns false when the queue is empty.
bool run_one(Store& store, Bytes seed);

}  // namespace tswb::server
