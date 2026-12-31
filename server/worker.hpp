#pragma once
#include "store.hpp"

namespace tswb::server {

inline constexpr std::uint32_t kRouteKind = 2;

// Runs the next queued job. Returns false when there is none, or to wait after an error.
bool run_one(Store& store, Bytes seed);

}  // namespace tswb::server
