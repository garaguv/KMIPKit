// Run with a configuration of OpenSSL that asks for `fips=yes` and loads no module
// (CMakeLists.txt): the properties alone are not the module.
#include "test_harness.hpp"

using namespace kmipkit;
using namespace kmipkit::test;

int main() {
    return run_suite("FipsState", {{"the_properties_without_the_module", [] {
        const FipsState state = fips_state();
        KMIP_CHECK(!state.in_use);
        KMIP_CHECK_EQ(state.openssl_version, openssl_version());
        KMIP_CHECK(state.fips_by_default);
        KMIP_CHECK(!state.provider_loaded);
        KMIP_CHECK(!state.provider_name.has_value());
        KMIP_CHECK(!state.provider_version.has_value());
    }}});
}
