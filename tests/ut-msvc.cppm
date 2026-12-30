module;
#include <stdlib.h> // UT uses the UCRT __argc and __argv macros.

export module boost.ut;
export import std;

// Keep UT's inline variables in the global module to avoid MSVC's unresolved ut::skip.
#define BOOST_UT_CXX_MODULES 1
extern "C++" {
#include "boost/ut.hpp"
}
