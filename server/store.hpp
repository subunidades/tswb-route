// Job ledger, idempotency and artifact access (design section 3), independent of HTTP.
#pragma once
#include <sqlite3.h>

#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <string>

#include "tswb/tswb.hpp"

namespace tswb::server {

struct Principal {
  std::string tenant, subject;
};

struct Queued {
  std::string id, payload;
};

struct Response {
  int status;
  std::string content_type, body;
};

Response problem(int status, const std::string& type, const std::string& title);
std::string sha256_hex(Bytes data);

class Store {
 public:
  using Clock = std::function<std::int64_t()>;  // seconds
  static constexpr std::int64_t kKeyTtl = 24 * 60 * 60;
  static constexpr std::size_t kMaxRequest = 1u << 20;
  static constexpr int kMaxQueued = 100;    // waiting jobs per subject
  static constexpr int kMaxAttempts = 3;    // tries after server-side errors
  static constexpr std::int64_t kJobTtl = 7 * kKeyTtl;  // finished jobs, from last submission

  Store(const std::string& path, std::vector<std::uint8_t> public_key, Clock clock);
  ~Store();
  Store(const Store&) = delete;
  Store& operator=(const Store&) = delete;

  Response submit(const Principal& who, const std::string& key, const std::string& payload);
  Response job(const Principal& who, const std::string& id);
  std::optional<std::string> artifact(const Principal& who, const std::string& container_sha256);

  // For the worker: the waiting job with the fewest failed tries, oldest first.
  std::optional<Queued> next();
  // For the worker: take a job that cannot be completed out of the queue.
  void fail(const std::string& job_id);
  // For the worker: a server-side error. Gives up after kMaxAttempts tries; submitting
  // the same request again then queues it afresh.
  void retry(const std::string& job_id);

  // For the worker. Stores the artifact only if its signature and contents verify.
  bool complete(const std::string& job_id, Bytes container, Bytes signature);

 private:
  Response record(const Principal& who, const std::string& key, const std::string& payload);
  void touch(const std::string& job_id, std::int64_t now);
  void purge(std::int64_t now);

  sqlite3* db_ = nullptr;
  std::vector<std::uint8_t> public_key_;
  Clock clock_;
  std::mutex db_mutex_, flight_mutex_;
  std::set<std::string> in_flight_;
};

}  // namespace tswb::server
