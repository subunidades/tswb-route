// Fastest route over predicted travel times. The request is untrusted text:
//   <source> <target>
//   <node> <node> <base_minutes> <traffic 0..1>     (one two-way road per line)
#pragma once
#include <optional>
#include <string>

namespace tswb::server {

inline constexpr std::size_t kMaxRoads = 10000;

// JSON {"path":[...],"minutes":m}, or nothing if the input is invalid or has no route.
std::optional<std::string> solve_route(const std::string& request);

}  // namespace tswb::server
