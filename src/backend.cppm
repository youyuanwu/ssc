export module ssc.crypto.backend;
import std;
export import ssc.crypto;

// Match the global-module forward declaration held by hasher.
export extern "C++" {
#include "hash_state.hpp"
}

export {
#include "backend.hpp"
}
