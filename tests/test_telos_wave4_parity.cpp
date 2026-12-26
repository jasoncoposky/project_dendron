#include "dendron/codec_lite3.hpp"
#include "dendron/synth.hpp"
#include "test_main.hpp"

#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include <cstdint>
#include <string_view>

using namespace dendron;
using namespace dendron::synth;

#ifdef DENDRON_USE_TELOS
TEST(wave4_synth_policy_lattice_and_bitsets) {
    // Deny overrides allow
    uint64_t allow[2] = {0xFFFFFFFFFFFFFFFFULL, 0x1ULL};
    uint64_t deny[2] = {(1ULL << 7), 0ULL};
    ASSERT_EQ(dendron_synth_op_allowed(7, {allow, 2}, {deny, 2}), 0);
    ASSERT_EQ(dendron_synth_op_allowed(8, {allow, 2}, {deny, 2}), 1);
    ASSERT_EQ(dendron_synth_op_allowed(64, {allow, 2}, {deny, 2}), 1);
    ASSERT_EQ(dendron_synth_op_allowed(65, {allow, 2}, {deny, 2}), 0);
    // Empty allowlist permits any non-denied op
    ASSERT_EQ(dendron_synth_op_allowed(120, {nullptr, 0}, {deny, 2}), 1);
    ASSERT_EQ(dendron_synth_op_allowed(7, {nullptr, 0}, {deny, 2}), 0);

    // ProofCheckStatus fail-closed aggregation
    uint8_t all_proven[3] = {0, 0, 0};
    uint8_t has_unknown[3] = {0, 2, 0};
    uint8_t has_cex[3] = {0, 2, 1};
    uint8_t all_skipped[2] = {3, 3};
    uint8_t bogus_val[2] = {0, 99};
    ASSERT_EQ(dendron_synth_aggregate_proof_status({all_proven, 3}), 0);
    ASSERT_EQ(dendron_synth_aggregate_proof_status({has_unknown, 3}), 2);
    ASSERT_EQ(dendron_synth_aggregate_proof_status({has_cex, 3}), 1);
    ASSERT_EQ(dendron_synth_aggregate_proof_status({all_skipped, 2}), 3);
    ASSERT_EQ(dendron_synth_aggregate_proof_status({bogus_val, 2}), 2);

    // Trust tier mutation gating (fail-closed on unknown tier 99)
    ASSERT_EQ(dendron_synth_tier_allows_mutation(0), 0);
    ASSERT_EQ(dendron_synth_tier_allows_mutation(1), 1);
    ASSERT_EQ(dendron_synth_tier_allows_mutation(2), 1);
    ASSERT_EQ(dendron_synth_tier_allows_mutation(99), 0);
}

TEST(wave4_codec_wire_header_and_fp_parse) {
    ASSERT_EQ(dendron_codec_validate_header(1, 1, 0x1234ULL, 0x1234ULL, 1, 50, 1000), 0);
    ASSERT_EQ(dendron_codec_validate_header(2, 1, 0x1234ULL, 0x1234ULL, 1, 50, 1000), 1);
    ASSERT_EQ(dendron_codec_validate_header(1, 1, 0x1234ULL, 0x5678ULL, 1, 50, 1000), 2);
    ASSERT_EQ(dendron_codec_validate_header(1, 1, 0x1234ULL, 0x5678ULL, 0, 50, 1000), 0);
    ASSERT_EQ(dendron_codec_validate_header(1, 1, 0x1234ULL, 0x1234ULL, 1, 1001, 1000), 3);

    uint64_t out = 0;
    auto parse = [&](std::string_view sv) {
        return dendron_codec_parse_fp_hex(
            {reinterpret_cast<const uint8_t*>(sv.data()), static_cast<int64_t>(sv.size())},
            {&out, 1});
    };
    ASSERT_EQ(parse("0x0123456789ABCDEF"), 1);
    ASSERT_EQ(out, 0x0123456789ABCDEFULL);
    ASSERT_EQ(parse("deadbeef"), 1);
    ASSERT_EQ(out, 0xdeadbeefULL);
    ASSERT_EQ(parse("0x"), 0);
    ASSERT_EQ(parse("0x1234567890abcdef0"), 0);  // >16 hex chars
    ASSERT_EQ(parse("0x123g"), 0);
}
#else
TEST(wave4_fallback_smoke) {
    ASSERT_EQ(static_cast<int>(TrustTier::PureReadOnly), 0);
}
#endif
