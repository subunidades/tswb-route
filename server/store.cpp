#include "store.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <initializer_list>
#include <stdexcept>
#include <variant>

#include "tswb/mldsa.hpp"

namespace tswb::server {
namespace {

std::string hex(Bytes b) {
  static const char* d = "0123456789abcdef";
  std::string s;
  for (auto c : b) { s += d[c >> 4]; s += d[c & 15]; }
  return s;
}

using Value = std::variant<std::string, std::int64_t>;  // strings are bound as blobs or text

// One prepared statement. All SQL is constant and all data is bound.
class Query {
 public:
  Query(sqlite3* db, const char* sql, std::initializer_list<Value> args) : db_(db) {
    if (sqlite3_prepare_v2(db, sql, -1, &st_, nullptr) != SQLITE_OK) fail();
    int i = 0;
    for (const auto& a : args) {
      ++i;
      const int rc = std::holds_alternative<std::int64_t>(a)
          ? sqlite3_bind_int64(st_, i, std::get<std::int64_t>(a))
          : sqlite3_bind_text(st_, i, std::get<std::string>(a).data(),
                              int(std::get<std::string>(a).size()), SQLITE_TRANSIENT);
      if (rc != SQLITE_OK) fail();
    }
  }
  ~Query() { sqlite3_finalize(st_); }
  Query(const Query&) = delete;
  Query& operator=(const Query&) = delete;
  bool step() {
    const int rc = sqlite3_step(st_);
    if (rc != SQLITE_ROW && rc != SQLITE_DONE) fail();
    return rc == SQLITE_ROW;
  }
  std::string text(int col) const {
    const auto* p = static_cast<const char*>(sqlite3_column_blob(st_, col));
    return p ? std::string(p, sqlite3_column_bytes(st_, col)) : std::string();
  }

 private:
  [[noreturn]] void fail() const { throw std::runtime_error(sqlite3_errmsg(db_)); }
  sqlite3* db_;
  sqlite3_stmt* st_ = nullptr;
};

void exec(sqlite3* db, const char* sql) {
  if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
    throw std::runtime_error(sqlite3_errmsg(db));
}

// Rolls back unless commit() ran.
struct Transaction {
  sqlite3* db;
  bool done = false;
  explicit Transaction(sqlite3* d) : db(d) { exec(db, "BEGIN IMMEDIATE"); }
  void commit() { exec(db, "COMMIT"); done = true; }
  ~Transaction() { if (!done) sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr); }
};

}  // namespace

Response problem(int status, const std::string& type, const std::string& title) {
  // Callers pass constants only, so no JSON escaping is needed.
  return {status, "application/problem+json",
          "{\"type\":\"urn:tswb:problem:" + type + "\",\"title\":\"" + title +
              "\",\"status\":" + std::to_string(status) + "}"};
}

std::string sha256_hex(Bytes data) {
  std::uint8_t out[32];
  unsigned len = 0;
  if (EVP_Digest(data.data(), data.size(), out, &len, EVP_sha256(), nullptr) != 1)
    throw std::runtime_error("sha256 failed");
  return hex({out, len});
}

Store::Store(const std::string& path, std::vector<std::uint8_t> public_key, Clock clock)
    : public_key_(std::move(public_key)), clock_(std::move(clock)) {
  if (sqlite3_open(path.c_str(), &db_) != SQLITE_OK) {
    sqlite3_close(db_);
    throw std::runtime_error("cannot open database");
  }
  sqlite3_busy_timeout(db_, 5000);
  // jobs is the durable ledger: its UNIQUE constraint outlives the idempotency keys.
  exec(db_,
       "PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;"
       "CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, tenant TEXT NOT NULL,"
       " subject TEXT NOT NULL, request_sha TEXT NOT NULL, container BLOB,"
       " container_sha TEXT, payload_sha TEXT, signature TEXT,"
       " UNIQUE(tenant, subject, request_sha));"
       "CREATE TABLE IF NOT EXISTS outbox(job_id TEXT PRIMARY KEY REFERENCES jobs(id),"
       " payload BLOB NOT NULL, sent INTEGER NOT NULL DEFAULT 0);"
       "CREATE TABLE IF NOT EXISTS keys(tenant TEXT, subject TEXT, route TEXT, key TEXT,"
       " request_sha TEXT NOT NULL, response TEXT NOT NULL, expires INTEGER NOT NULL,"
       " PRIMARY KEY(tenant, subject, route, key));"
       // Separate tables, so databases made by earlier versions keep working.
       "CREATE TABLE IF NOT EXISTS retries(job_id TEXT PRIMARY KEY, attempts INTEGER NOT NULL);"
       "CREATE TABLE IF NOT EXISTS seen(job_id TEXT PRIMARY KEY, at INTEGER NOT NULL);");
  Query(db_, "INSERT OR IGNORE INTO seen SELECT id, ? FROM jobs", {clock_()}).step();
}

// Records a submission. A job that was given up on goes back in the queue.
void Store::touch(const std::string& job_id, std::int64_t now) {
  Query(db_, "INSERT OR REPLACE INTO seen VALUES(?,?)", {job_id, now}).step();
  Query(db_, "UPDATE outbox SET sent=0 WHERE job_id=? AND sent=3", {job_id}).step();
  if (sqlite3_changes(db_) == 1) Query(db_, "DELETE FROM retries WHERE job_id=?", {job_id}).step();
}

// Removes finished jobs nobody has submitted for kJobTtl. Waiting jobs are kept.
void Store::purge(std::int64_t now) {
  Query(db_, "DELETE FROM keys WHERE expires <= ?", {now}).step();
  const std::string old =
      "SELECT job_id FROM seen WHERE at <= ? AND job_id IN (SELECT job_id FROM outbox WHERE sent<>0)";
  const std::int64_t before = now - kJobTtl;
  Query(db_, ("DELETE FROM retries WHERE job_id IN (" + old + ")").c_str(), {before}).step();
  // outbox references jobs, so it goes first; seen is cleared last.
  Query(db_, ("DELETE FROM outbox WHERE job_id IN (" + old + ")").c_str(), {before}).step();
  Query(db_, "DELETE FROM jobs WHERE id NOT IN (SELECT job_id FROM outbox)", {}).step();
  Query(db_, "DELETE FROM seen WHERE job_id NOT IN (SELECT id FROM jobs)", {}).step();
}

Store::~Store() { sqlite3_close(db_); }

Response Store::submit(const Principal& who, const std::string& key, const std::string& payload) {
  if (key.empty() || key.size() > 255)
    return problem(400, "idempotency-key", "Idempotency-Key of 1 to 255 bytes is required");
  if (payload.empty()) return problem(400, "empty-request", "Request body is empty");
  if (payload.size() > kMaxRequest) return problem(413, "too-large", "Request body is too large");

  // Length prefixes keep different scopes from producing the same string.
  std::string scope;
  for (const auto* s : {&who.tenant, &who.subject, &key})
    scope += std::to_string(s->size()) + ":" + *s;
  {
    std::lock_guard lock(flight_mutex_);
    if (!in_flight_.insert(scope).second)
      return problem(409, "in-progress", "A request with this key is in progress");
  }
  struct Release {
    Store* s;
    const std::string& k;
    ~Release() { std::lock_guard lock(s->flight_mutex_); s->in_flight_.erase(k); }
  } release{this, scope};

  std::lock_guard lock(db_mutex_);
  return record(who, key, payload);
}

Response Store::record(const Principal& who, const std::string& key, const std::string& payload) {
  const std::string sha =
      sha256_hex({reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size()});
  const std::string route = "POST /v1/jobs";
  const std::int64_t now = clock_();
  Transaction tx(db_);
  purge(now);
  {
    Query q(db_,
            "SELECT request_sha, response FROM keys WHERE tenant=? AND subject=? AND route=? AND key=?",
            {who.tenant, who.subject, route, key});
    if (q.step()) {
      if (q.text(0) != sha)
        return problem(422, "key-reused", "Idempotency-Key was used with a different request");
      const std::string saved = q.text(1);
      touch(saved.substr(11, 32), now);  // {"job_id":"<32 hex>"}
      tx.commit();
      return {202, "application/json", saved};
    }
  }
  std::string id;
  {
    Query q(db_, "SELECT id FROM jobs WHERE tenant=? AND subject=? AND request_sha=?",
            {who.tenant, who.subject, sha});
    if (q.step()) id = q.text(0);
  }
  if (id.empty()) {
    Query waiting(db_,
                  "SELECT COUNT(*) FROM jobs JOIN outbox ON job_id=id"
                  " WHERE tenant=? AND subject=? AND sent=0",
                  {who.tenant, who.subject});
    if (waiting.step() && std::stoi(waiting.text(0)) >= kMaxQueued)
      return problem(429, "queue-full", "Too many jobs are waiting; try again later");
    std::uint8_t random[16];
    if (RAND_bytes(random, sizeof random) != 1) throw std::runtime_error("no randomness");
    id = hex(random);
    Query(db_, "INSERT INTO jobs(id, tenant, subject, request_sha) VALUES(?,?,?,?)",
          {id, who.tenant, who.subject, sha}).step();
    Query(db_, "INSERT INTO outbox(job_id, payload) VALUES(?,?)", {id, payload}).step();
  }
  touch(id, now);
  const std::string response = "{\"job_id\":\"" + id + "\"}";
  Query(db_, "INSERT INTO keys VALUES(?,?,?,?,?,?,?)",
        {who.tenant, who.subject, route, key, sha, response, now + kKeyTtl}).step();
  tx.commit();
  return {202, "application/json", response};
}

Response Store::job(const Principal& who, const std::string& id) {
  std::lock_guard lock(db_mutex_);
  Query q(db_,
          "SELECT id, container_sha, payload_sha, signature,"
          " (SELECT sent FROM outbox WHERE job_id=jobs.id) FROM jobs "
          "WHERE id=? AND tenant=? AND subject=?",
          {id, who.tenant, who.subject});
  if (!q.step()) return problem(404, "not-found", "No such job");
  if (q.text(4) == "2" || q.text(4) == "3")
    return {200, "application/json", "{\"job_id\":\"" + q.text(0) + "\",\"status\":\"failed\"}"};
  if (q.text(1).empty())
    return {200, "application/json", "{\"job_id\":\"" + q.text(0) + "\",\"status\":\"queued\"}"};
  return {200, "application/json",
          "{\"job_id\":\"" + q.text(0) + "\",\"status\":\"done\",\"container_sha256\":\"" +
              q.text(1) + "\",\"payload_sha256\":\"" + q.text(2) + "\",\"signature\":\"" +
              q.text(3) + "\",\"result_url\":\"/v1/artifacts/" + q.text(1) + "\"}"};
}

std::optional<std::string> Store::artifact(const Principal& who, const std::string& sha) {
  std::lock_guard lock(db_mutex_);
  Query q(db_, "SELECT container FROM jobs WHERE container_sha=? AND tenant=? AND subject=?",
          {sha, who.tenant, who.subject});
  if (!q.step()) return std::nullopt;
  return q.text(0);
}

std::optional<Queued> Store::next() {
  std::lock_guard lock(db_mutex_);
  Query q(db_,
          "SELECT job_id, payload FROM outbox LEFT JOIN retries USING(job_id) WHERE sent=0"
          " ORDER BY IFNULL(attempts, 0), outbox.rowid LIMIT 1",
          {});
  if (!q.step()) return std::nullopt;
  return Queued{q.text(0), q.text(1)};
}

void Store::fail(const std::string& job_id) {
  std::lock_guard lock(db_mutex_);
  Query(db_, "UPDATE outbox SET sent=2 WHERE job_id=? AND sent=0", {job_id}).step();
}

void Store::retry(const std::string& job_id) {
  std::lock_guard lock(db_mutex_);
  Transaction tx(db_);
  Query(db_,
        "INSERT INTO retries VALUES(?, 1) ON CONFLICT(job_id) DO UPDATE SET attempts=attempts+1",
        {job_id}).step();
  Query(db_,
        "UPDATE outbox SET sent=3 WHERE job_id=? AND sent=0 AND"
        " (SELECT attempts FROM retries WHERE job_id=outbox.job_id) >= ?",
        {job_id, std::int64_t{kMaxAttempts}}).step();
  tx.commit();
}

bool Store::complete(const std::string& job_id, Bytes container, Bytes signature) {
  const Result r = decode(container, mldsa87_verifier(public_key_, signature));
  if (r.error != Error::ok) return false;
  const std::string bytes(reinterpret_cast<const char*>(container.data()), container.size());
  std::lock_guard lock(db_mutex_);
  Transaction tx(db_);
  Query(db_,
        "UPDATE jobs SET container=?, container_sha=?, payload_sha=?, signature=? "
        "WHERE id=? AND container IS NULL",
        {bytes, sha256_hex(container), hex(container.subspan(28, 32)), hex(signature), job_id})
      .step();
  const bool changed = sqlite3_changes(db_) == 1;
  if (changed) Query(db_, "UPDATE outbox SET sent=1 WHERE job_id=?", {job_id}).step();
  tx.commit();
  return changed;
}

}  // namespace tswb::server
