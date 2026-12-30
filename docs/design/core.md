# Core: errors, memory and randomness

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.core;` or `#include <ssc/core.hpp>`

The core supplies the same ownership and failure rules to every component.
It does not require a certificate store or a crypto session.

## Results and types

```cpp
namespace ssc {
    template<class T> using result = std::expected<T, error>;
    using bytes = std::vector<std::byte>;
    using byte_view = std::span<const std::byte>;
}
```

Use `ssc::result<T>` for fallible operations and `ssc::result<void>` for
mutations without a return value. An `error` contains a stable `errc`, operation and optional
provider-qualified native code. Translate errors at the provider boundary
while native diagnostics are still available.

| Condition | Representation |
| --- | --- |
| Invalid encoding, malformed selector or input limit exceeded | `invalid_data`, `invalid_argument` or `limit_exceeded` |
| Missing store, access failure, duplicate or absent entry | `store_not_found`, `access_denied`, `already_exists` or `not_found` |
| No key, incorrect association or disallowed export | `key_not_found`, `key_mismatch` or `key_not_exportable` |
| Unsupported provider capability or policy | `not_supported`, never a weaker substitute |
| Conflicting cryptographic backends in one operation | `provider_mismatch`, never implicit key transfer |
| Completed search with no matches | Successful empty collection |
| Completed verification with a negative verdict | Successful evaluation with an explicit negative verdict |

Errors must not include secret contents, raw buffers, passwords or unfiltered
provider logs. Return errors to the caller; SSC does not configure logging.

Use UTF-8 for text, `std::filesystem::path` for paths and
`std::chrono::sys_seconds` for UTC timestamps. Input spans and string views
are borrowed for one call. Long-lived filters and policies own their inputs.
Return owned bytes for public data and secure storage for sensitive output.
RAII wrappers release each native resource exactly once, including on error.

## Secret storage

`secure_buffer` owns a move-only byte allocation. `secure_string` provides
the same semantics for UTF-8 passwords without implicit conversion to
`std::string`. Expose explicit, short-lived views; do not expose ordinary
formatting, serialization or implicit copying.

- Erase the entire owned allocation before release or replacement, including
  move assignment. On resize, erase discarded storage. Avoid inline string
  storage that leaves copies after a move.
- Use a non-elidable platform primitive such as `explicit_bzero` or
  `SecureZeroMemory`. `secure_erase(span)` also accepts caller-owned memory.
- If memory locking is requested, report failure rather than claiming that
  unlocked memory is locked. Erasure cannot protect copies made by callers,
  provider internals, crash dumps or earlier paging.
- `fixed_time_equals(a, b)` uses a constant-time comparison for equal-length
  secrets. Lengths are not secret. Do not promise constant-time processing of
  arbitrary strings or variable-length parsing.

## Random bytes

```cpp
#include <expected>
import ssc.core;

ssc::result<ssc::secure_buffer> new_secret()
{
    ssc::secure_buffer secret(32);
    auto filled = ssc::random::fill(secret.bytes());
    if (!filled) return std::unexpected(filled.error());
    return secret;
}
```

Use the OS cryptographic RNG independently of [provider selection](providers.md).
Success means the whole output
was filled. On failure wipe partial output and return an error; never fall
back to a simulation PRNG. Use provider key generation for asymmetric keys.

**Acceptance:** Exercise replacement, destruction, empty spans and move
assignment with a test allocator that observes storage before release. Inject
an RNG failure after a partial write. Check error formatting for accidental
secret disclosure and verify comparisons with equal and unequal inputs.
