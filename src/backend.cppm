export module ssc.crypto.backend;
import std;
export import ssc.crypto;

// Match the global-module forward declarations in the public header.
export extern "C++" {
#include "hash_state.hpp"
#include "private_key.hpp"
}

export {
#include "backend.hpp"
}
