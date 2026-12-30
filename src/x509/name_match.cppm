export module ssc.x509.name_match;
import std;

export namespace ssc::x509::detail {

template<class Text>
bool equal_name(const Text& left, std::string_view right)
{
    auto fold = [](auto c) { return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c; };
    return std::ranges::equal(left, right, std::ranges::equal_to{}, fold, fold);
}

}
