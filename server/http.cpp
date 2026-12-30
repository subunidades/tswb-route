#include "http.hpp"

namespace tswb::server {
namespace {

void send(httplib::Response& res, const Response& r) {
  res.status = r.status;
  res.set_content(r.body, r.content_type);
}

}  // namespace

void add_routes(httplib::Server& http, Store& store, std::map<std::string, Principal> tokens) {
  using Handler = std::function<void(const Principal&, const httplib::Request&, httplib::Response&)>;
  // Every route goes through this bearer check.
  const auto guard = [tokens](Handler next) {
    return [tokens, next](const httplib::Request& req, httplib::Response& res) {
      const std::string h = req.get_header_value("Authorization");
      if (h.rfind("Bearer ", 0) == 0 && h.size() > 7) {
        // Looking up a hash avoids leaking the token through comparison timing.
        const auto it = tokens.find(
            sha256_hex({reinterpret_cast<const std::uint8_t*>(h.data()) + 7, h.size() - 7}));
        if (it != tokens.end()) return next(it->second, req, res);
      }
      res.set_header("WWW-Authenticate", "Bearer");
      send(res, problem(401, "unauthenticated", "A valid bearer token is required"));
    };
  };

  http.set_payload_max_length(Store::kMaxRequest);
  http.set_exception_handler([](const auto&, httplib::Response& res, std::exception_ptr) {
    send(res, problem(500, "internal", "Internal error"));
  });
  http.Post("/v1/jobs", guard([&store](const Principal& who, const auto& req, auto& res) {
    send(res, store.submit(who, req.get_header_value("Idempotency-Key"), req.body));
  }));
  http.Get(R"(/v1/jobs/([0-9a-f]{32}))", guard([&store](const Principal& who, const auto& req, auto& res) {
    send(res, store.job(who, req.matches[1]));
  }));
  http.Get(R"(/v1/artifacts/([0-9a-f]{64}))", guard([&store](const Principal& who, const auto& req, auto& res) {
    const std::string sha = req.matches[1];
    const auto body = store.artifact(who, sha);
    if (!body) return send(res, problem(404, "not-found", "No such artifact"));
    res.set_header("ETag", "\"" + sha + "\"");
    res.set_header("Cache-Control", "private, no-store");
    res.set_content(*body, "application/octet-stream");  // the library applies Range
  }));
}

}  // namespace tswb::server
