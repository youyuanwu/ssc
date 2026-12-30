export module ssc.x509.der;
import std;
import ssc.x509;

export extern "C++" {
#include "der_reader.hpp"
}

export {
#include "der.hpp"
}
