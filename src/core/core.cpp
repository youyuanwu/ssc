import std;
import ssc.core;

namespace ssc {

std::error_code make_error_code(errc code) noexcept
{
    struct category final : std::error_category {
        const char* name() const noexcept override { return "ssc"; }
        std::string message(int value) const override
        {
            switch (static_cast<errc>(value)) {
            case errc::invalid_argument: return "Invalid argument";
            case errc::invalid_state: return "Invalid operation for the current state";
            case errc::not_supported: return "Operation not supported";
            case errc::limit_exceeded: return "Resource limit exceeded";
            case errc::provider_failure: return "Cryptographic provider failed";
            case errc::random_failure: return "Random number generation failed";
            case errc::io_error: return "Input/output error";
            case errc::provider_mismatch: return "Cryptographic providers do not match";
            }
            return "Unknown SSC error";
        }
    };
    static const category instance;
    return {static_cast<int>(code), instance};
}

bool fixed_time_equals(byte_view left, byte_view right) noexcept
{
    if (left.size() != right.size()) return false;
    // Volatile reads keep the optimizer from skipping bytes after a mismatch.
    const volatile std::byte* a = left.data();
    const volatile std::byte* b = right.data();
    std::byte difference{};
    for (std::size_t i = 0; i < left.size(); ++i) {
        difference |= a[i] ^ b[i];
    }
    return difference == std::byte{};
}

secure_buffer::secure_buffer(std::size_t size) : storage_(size) {}

secure_buffer::~secure_buffer()
{
    secure_erase(storage_);
}

secure_buffer::secure_buffer(secure_buffer&& other) noexcept
{
    storage_.swap(other.storage_);
}

secure_buffer& secure_buffer::operator=(secure_buffer&& other) noexcept
{
    if (this != &other) {
        secure_buffer previous(std::move(*this));
        storage_.swap(other.storage_);
    }
    return *this;
}

void secure_buffer::resize(std::size_t size)
{
    if (size == storage_.size()) return;
    secure_buffer replacement(size);
    std::copy_n(storage_.begin(), std::min(size, storage_.size()), replacement.storage_.begin());
    storage_.swap(replacement.storage_);
}

secure_string::secure_string(std::string_view value) : storage_(value.size())
{
    if (!value.empty()) std::memcpy(storage_.bytes().data(), value.data(), value.size());
}

std::string_view secure_string::view() const noexcept
{
    auto value = storage_.bytes();
    if (value.empty()) return {};
    return {reinterpret_cast<const char*>(value.data()), value.size()};
}

}
