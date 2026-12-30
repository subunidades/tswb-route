#include <cstdio>
#include <string>

#include "route.hpp"

using tswb::server::solve_route;

static int failures = 0;
static void check(const char* name, bool ok) {
  if (!ok) { std::printf("FAIL %s\n", name); ++failures; }
}

int main() {
  const auto starts = [](const std::string& in, const std::string& want) {
    const auto r = solve_route(in);
    return r && r->rfind(want, 0) == 0;
  };
  check("direct", starts("A C\nA B 5 0\nB C 5 0\nA C 8 0\n", "{\"path\":[\"A\",\"C\"]"));
  check("traffic detour", starts("A C\nA B 5 0\nB C 5 0\nA C 8 1\n", "{\"path\":[\"A\",\"B\",\"C\"]"));
  check("same node", starts("A A\nA B 1 0\n", "{\"path\":[\"A\"],\"minutes\":0.00}"));
  for (const char* bad : {"", "A\n", "A B\n", "A B\nA B -1 0\n", "A B\nA B 1 2\n", "A B\nA B nan 0\n",
                          "A B\nA B 1 0 x\n", "A B\nA\" B 1 0\n", "A D\nA B 1 0\nC D 1 0\n"})
    check(bad, !solve_route(bad));
  std::string many = "A B\n";
  for (std::size_t i = 0; i <= tswb::server::kMaxRoads; ++i) many += "A B 1 0\n";
  check("too many roads", !solve_route(many));
  std::printf(failures ? "%d FAILED\n" : "ALL TESTS PASSED\n", failures);
  return failures != 0;
}
