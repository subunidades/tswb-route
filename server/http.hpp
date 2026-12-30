#pragma once
#include <httplib.h>

#include <map>

#include "store.hpp"

namespace tswb::server {

// tokens maps the SHA-256 (hex) of a bearer token to its owner.
void add_routes(httplib::Server& http, Store& store, std::map<std::string, Principal> tokens);

}  // namespace tswb::server
