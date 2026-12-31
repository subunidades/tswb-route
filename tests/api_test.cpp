#include <cstdio>
#include <string>
#include <thread>

#include "http.hpp"
#include "tswb/mldsa.hpp"
#include "worker.hpp"

using namespace tswb::server;
using Buf = std::vector<std::uint8_t>;

static int failures = 0;
static void check(const char* name, bool ok) {
  if (!ok) { std::printf("FAIL %s\n", name); ++failures; }
}

int main() {
  const Buf seed(tswb::kSeedSize, 3);
  std::int64_t now = 1000;
  Store store(":memory:", tswb::mldsa87_public_key(seed), [&] { return now; });
  const Principal alice{"t1", "alice"}, bob{"t2", "bob"};
  const auto id_of = [](const Response& r) { return r.body.substr(11, 32); };

  const auto first = store.submit(alice, "k1", "work");
  check("accepted", first.status == 202);
  check("replay", store.submit(alice, "k1", "work").body == first.body);
  check("reuse", store.submit(alice, "k1", "other").status == 422);
  check("no key", store.submit(alice, "", "work").status == 400);
  check("too big", store.submit(alice, "k9", std::string(Store::kMaxRequest + 1, 'a')).status == 413);
  now += Store::kKeyTtl + 1;
  check("replay after expiry", store.submit(alice, "k1", "work").body == first.body);
  check("other tenant", store.submit(bob, "k1", "work").body != first.body);

  const std::string id = id_of(first);
  check("queued", store.job(alice, id).body.find("queued") != std::string::npos);
  check("job hidden", store.job(bob, id).status == 404);

  const Buf box = tswb::encode(1, Buf(500, 'r'), true);
  const Buf sig = tswb::mldsa87_sign(seed, tswb::signed_region(box));
  Buf bad = sig;
  bad[0] ^= 1;
  check("bad signature refused", !store.complete(id, box, bad));
  check("complete", store.complete(id, box, sig));
  check("only once", !store.complete(id, box, sig));
  const std::string sha = sha256_hex(box);
  check("done", store.job(alice, id).body.find(sha) != std::string::npos);

  const std::string token(32, 'a'), other(32, 'b');
  const auto digest = [](const std::string& s) {
    return sha256_hex({reinterpret_cast<const std::uint8_t*>(s.data()), s.size()});
  };
  httplib::Server http;
  add_routes(http, store, {{digest(token), alice}, {digest(other), bob}});
  const int port = http.bind_to_any_port("127.0.0.1");
  std::thread server([&] { http.listen_after_bind(); });
  http.wait_until_ready();
  httplib::Client client("127.0.0.1", port);
  const auto auth = [](const std::string& t) { return httplib::Headers{{"Authorization", "Bearer " + t}}; };
  const std::string url = "/v1/artifacts/" + sha, body(box.begin(), box.end());

  auto r = client.Get(url);
  check("no token", r && r->status == 401);
  r = client.Get(url, auth(other));
  check("cross tenant", r && r->status == 404);
  r = client.Get(url, auth(token));
  check("download", r && r->status == 200 && r->body == body);
  auto headers = auth(token);
  headers.emplace("Range", "bytes=0-3");
  r = client.Get(url, headers);
  check("range", r && r->status == 206 && r->body == "TSWB");
  headers = auth(token);
  headers.emplace("Idempotency-Key", "h1");
  r = client.Post("/v1/jobs", headers, "over http", "application/octet-stream");
  check("post", r && r->status == 202);

  // End to end: submit over HTTP, run the worker, download and verify as a client would.
  check("backlog", run_one(store, seed) && run_one(store, seed) && !run_one(store, seed));
  const auto field = [](const std::string& json, const std::string& name) {
    const auto at = json.find("\"" + name + "\":\"");
    if (at == std::string::npos) return std::string();
    const auto from = at + name.size() + 4;
    return json.substr(from, json.find('"', from) - from);
  };
  headers = auth(token);
  headers.emplace("Idempotency-Key", "e2e");
  r = client.Post("/v1/jobs", headers, "A C\nA B 5 0\nB C 5 0\nA C 8 1\n", "application/octet-stream");
  const std::string job = r ? field(r->body, "job_id") : "";
  check("worker ran", run_one(store, seed));
  r = client.Get("/v1/jobs/" + job, auth(token));
  const std::string status = r ? r->body : "";
  const std::string hex = field(status, "signature");
  Buf signature;
  for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
    signature.push_back(std::uint8_t(std::stoi(hex.substr(i, 2), nullptr, 16)));
  r = client.Get(field(status, "result_url"), auth(token));
  const Buf download = r ? Buf(r->body.begin(), r->body.end()) : Buf();
  const auto result = tswb::decode(download, tswb::mldsa87_verifier(tswb::mldsa87_public_key(seed), signature));
  check("verified download", result.error == tswb::Error::ok && result.artifact.kind == kRouteKind &&
                                 std::string(result.artifact.payload.begin(), result.artifact.payload.end())
                                     .rfind("{\"path\":[\"A\",\"B\",\"C\"]", 0) == 0);
  const std::string signed_json(result.artifact.payload.begin(), result.artifact.payload.end());
  check("bound to request",
        signed_json.find("\"request_sha256\":\"" + digest("A C\nA B 5 0\nB C 5 0\nA C 8 1\n") + "\"") !=
            std::string::npos);

  // A job the worker cannot finish must not block the queue.
  const auto doomed = store.submit(alice, "bad", "A B\nA B 1 0\n");
  const std::string doomed_id = id_of(doomed);
  const auto status_of = [&](const std::string& job_id, const char* want) {
    return store.job(alice, job_id).body.find(want) != std::string::npos;
  };
  const Buf wrong(tswb::kSeedSize, 9);
  const auto later = store.submit(alice, "later", "A B\nA B 2 0\n");
  run_one(store, wrong);
  run_one(store, seed);
  check("error does not stall queue", status_of(id_of(later), "done") && status_of(doomed_id, "queued"));
  run_one(store, wrong);
  run_one(store, wrong);
  check("gives up", status_of(doomed_id, "failed") && !run_one(store, seed));
  check("same key requeues", store.submit(alice, "bad", "A B\nA B 1 0\n").body == doomed.body &&
                                 status_of(doomed_id, "queued"));
  check("then succeeds", run_one(store, seed) && status_of(doomed_id, "done"));

  const auto invalid = store.submit(alice, "junk", "junk");
  run_one(store, seed);
  store.submit(alice, "junk2", "junk");
  check("bad input stays failed", status_of(id_of(invalid), "failed") && !run_one(store, seed));

  const Principal carol{"t3", "carol"};
  for (int i = 0; i < Store::kMaxQueued; ++i)
    store.submit(carol, "q" + std::to_string(i), "r" + std::to_string(i));
  check("queue full", store.submit(carol, "over", "over").status == 429);
  check("repeat allowed when full", store.submit(carol, "again", "r0").status == 202);
  check("others unaffected", store.submit(bob, "free", "free").status == 202);

  now += Store::kJobTtl + 1;
  store.submit(bob, "sweep", "sweep");
  check("old job removed", store.job(alice, doomed_id).status == 404);
  check("waiting job kept", store.next().has_value() && store.submit(carol, "x", "x").status == 429);

  http.stop();
  server.join();
  std::printf(failures ? "%d FAILED\n" : "ALL TESTS PASSED\n", failures);
  return failures != 0;
}
