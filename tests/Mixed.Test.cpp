import boost.ut;

bool mixed_round_trip();

int main()
{
    using namespace boost::ut;
    "header_and_module_share_types"_test = [] {
        expect(mixed_round_trip());
    };
}
