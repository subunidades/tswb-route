#include "route.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <functional>
#include <map>
#include <queue>
#include <sstream>
#include <vector>

#include "model.hpp"

namespace tswb::server {
namespace {

// Names go into JSON unescaped, so only these characters are allowed.
bool valid_name(const std::string& s) {
  return !s.empty() && s.size() <= 32 && std::all_of(s.begin(), s.end(), [](unsigned char c) {
    return std::isalnum(c) || c == '_' || c == '-';
  });
}

double predict(double base, double traffic) {
  const double m = kModel[0] + kModel[1] * base + kModel[2] * traffic + kModel[3] * base * traffic;
  return std::max(0.0, m);  // Dijkstra needs non-negative weights
}

}  // namespace

std::optional<std::string> solve_route(const std::string& request) {
  std::istringstream in(request);
  std::string line, source, target, extra;
  if (!std::getline(in, line)) return std::nullopt;
  std::istringstream head(line);
  if (!(head >> source >> target) || (head >> extra) || !valid_name(source) || !valid_name(target))
    return std::nullopt;

  std::map<std::string, std::vector<std::pair<std::string, double>>> graph;
  std::size_t roads = 0;
  while (std::getline(in, line)) {
    if (line.find_first_not_of(" \t\r") == std::string::npos) continue;
    std::istringstream row(line);
    std::string a, b;
    double base = 0, traffic = 0;
    if (!(row >> a >> b >> base >> traffic) || (row >> extra) || !valid_name(a) || !valid_name(b) ||
        !(base > 0 && base <= 1e6) || !(traffic >= 0 && traffic <= 1) || ++roads > kMaxRoads)
      return std::nullopt;
    const double minutes = predict(base, traffic);
    graph[a].emplace_back(b, minutes);
    graph[b].emplace_back(a, minutes);
  }
  if (!graph.count(source) || !graph.count(target)) return std::nullopt;

  using Item = std::pair<double, std::string>;
  std::priority_queue<Item, std::vector<Item>, std::greater<Item>> open;
  std::map<std::string, double> best{{source, 0.0}};
  std::map<std::string, std::string> previous;
  open.emplace(0.0, source);
  while (!open.empty()) {
    const auto [cost, node] = open.top();
    open.pop();
    if (node == target) break;
    if (cost > best[node]) continue;  // stale entry
    for (const auto& [next, minutes] : graph[node]) {
      const double total = cost + minutes;
      const auto it = best.find(next);
      if (it == best.end() || total < it->second) {
        best[next] = total;
        previous[next] = node;
        open.emplace(total, next);
      }
    }
  }
  if (!best.count(target)) return std::nullopt;

  std::vector<std::string> path{target};
  while (path.back() != source) path.push_back(previous.at(path.back()));
  std::string json = "{\"path\":[";
  for (auto it = path.rbegin(); it != path.rend(); ++it)
    json += (it == path.rbegin() ? "\"" : ",\"") + *it + "\"";
  char minutes[32];
  std::snprintf(minutes, sizeof minutes, "%.2f", best[target]);
  return json + "],\"minutes\":" + minutes + "}";
}

}  // namespace tswb::server
