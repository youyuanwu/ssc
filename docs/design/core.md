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
mutations without a return value. All components share `ssc::error`, so
`and_then` and `std::unexpected` propagate failures across domains without
converting the error type. Its `code` is a `std::error_code`. Each component
defines its enums, `make_error_code` overloads and `std::is_error_code_enum`
specializations. A single compiled category per domain serves both header
and module callers. Include `<system_error>` or `import std;` for comparisons.

| Enum | Category name | Examples |
| --- | --- | --- |
| `ssc::errc` | `ssc` | `invalid_argument`, `invalid_state`, `not_supported`, `limit_exceeded`, `provider_failure`, `provider_mismatch`, `random_failure`, `io_error` |
| `ssc::crypto::errc` | `ssc.crypto` | `invalid_hash_algorithm` |
| `ssc::crypto::key_errc` | `ssc.crypto.key` | `invalid_key_size`, `unsupported_curve`, `invalid_signature_scheme`, `incompatible_key`, `key_not_found`, `key_already_present`, `key_mismatch`, `invalid_key_encoding`, `key_not_exportable`, `key_decryption_failed`, `key_in_use` |
| `ssc::x509::certificate_errc` | `ssc.x509.certificate` | `invalid_encoding`, `invalid_extension`, `duplicate_extension`, `pkcs12_integrity_failed`, `ambiguous_identity` |
| `ssc::x509::store_errc` | `ssc.x509.store` | `not_found`, `store_not_found`, `already_exists`, `access_denied`, `read_only`, `key_rollback_failed` |
| `ssc::cms::errc` | `ssc.cms` | `invalid_envelope`, `recipient_not_found`, `decryption_failed`, `invalid_signed_data` |

Compare `failure.code` with the enum directly. Numeric values are nonzero
and local to a category. Use `code.message()` for diagnostics, not control
flow. Translate provider errors at the boundary, retaining `operation`,
`source` and `native_code` separately from the portable code.

**Migration:** Rebuild callers because the `error` layout changed. Replace
`ssc::errc::invalid_data` checks with the applicable `certificate_errc` values,
and move `already_exists` and `not_found` checks to `store_errc`. Unknown
hash algorithms now report `crypto::errc::invalid_hash_algorithm` rather than
`ssc::errc::invalid_argument`. Never compare codes by `value()` alone.

| Condition | Representation |
| --- | --- |
| Malformed selector or input limit exceeded | `invalid_argument` or `limit_exceeded` |
| Duplicate or absent store entry | `already_exists` or `not_found` |
| Absent, already associated or mismatched private key | `key_not_found`, `key_already_present` or `key_mismatch` |
| Deletion while an SSC key handle is shared | `key_in_use` |
| Incorrect password or invalid decrypted key encoding | `key_decryption_failed` |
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
