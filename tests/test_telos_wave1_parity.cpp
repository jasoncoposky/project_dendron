#include "dendron/synth.hpp"
#include "dendron/types.hpp"
#include "test_main.hpp"

#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include <array>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

using namespace dendron;
using namespace dendron::synth;

namespace {

#ifdef DENDRON_USE_TELOS
telos_slice_u8 as_slice(std::string_view sv) noexcept {
    return telos_slice_u8{reinterpret_cast<const uint8_t*>(sv.data()),
                          static_cast<int64_t>(sv.size())};
}
#endif

}  // namespace

TEST(wave1_sha256_nist_vectors) {
    // FIPS 180-4 / NIST CAVP standard test vectors
    ASSERT_EQ(sha256_hex(""),
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    ASSERT_EQ(sha256_hex("abc"),
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    ASSERT_EQ(sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    // Boundary lengths around 55 / 56 / 63 / 64 / 128 bytes
    std::string s55(55, 'a');
    std::string s56(56, 'a');
    std::string s64(64, 'a');
    std::string s128(128, 'a');
    ASSERT_EQ(sha256_hex(s55),
              "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318");
    ASSERT_EQ(sha256_hex(s56),
              "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a");
    ASSERT_EQ(sha256_hex(s64),
              "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb");
    ASSERT_EQ(sha256_hex(s128),
              "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e");
}

TEST(wave1_hmac_sha256_rfc4231_vectors) {
    // RFC 4231 Test Case 1: key = 20x 0x0b, data = "Hi There"
    std::vector<uint8_t> key1(20, 0x0bu);
    std::string_view data1 = "Hi There";
    ASSERT_EQ(hmac_sha256_hex(key1, std::span<const uint8_t>(
                                        reinterpret_cast<const uint8_t*>(data1.data()),
                                        data1.size())),
              "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

    // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
    std::string_view key2 = "Jefe";
    std::string_view data2 = "what do ya want for nothing?";
    ASSERT_EQ(hmac_sha256_hex(
                  std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(key2.data()), key2.size()),
                  std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(data2.data()), data2.size())),
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    // RFC 4231 Test Case 6: key > 64 bytes (131x 0xaa)
    std::vector<uint8_t> key6(131, 0xaau);
    std::string_view data6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    ASSERT_EQ(hmac_sha256_hex(
                  key6,
                  std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(data6.data()), data6.size())),
              "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
}

TEST(wave1_base64_rfc4648_and_strict_reject) {
    auto enc = [](std::string_view s) {
        return base64_encode(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(s.data()), s.size()));
    };
    ASSERT_EQ(enc(""), "");
    ASSERT_EQ(enc("f"), "Zg==");
    ASSERT_EQ(enc("fo"), "Zm8=");
    ASSERT_EQ(enc("foo"), "Zm9v");
    ASSERT_EQ(enc("foob"), "Zm9vYg==");
    ASSERT_EQ(enc("fooba"), "Zm9vYmE=");
    ASSERT_EQ(enc("foobar"), "Zm9vYmFy");

    for (std::string_view s : {"", "f", "fo", "foo", "foob", "fooba", "foobar"}) {
        auto dec = base64_decode(enc(s));
        ASSERT_TRUE(dec.has_value());
        std::string back(reinterpret_cast<const char*>(dec->data()), dec->size());
        ASSERT_EQ(back, std::string(s));
    }

    // Strict rejection: non-zero padding bits, bad length, mid-stream '=', bad chars
    ASSERT_FALSE(base64_decode("Zm9").has_value());
    ASSERT_FALSE(base64_decode("Zh==").has_value());  // non-canonical padding bits
    ASSERT_FALSE(base64_decode("Zm9=").has_value());  // non-canonical padding bits
    ASSERT_FALSE(base64_decode("Zg==Zg==").has_value());
    ASSERT_FALSE(base64_decode("Zm9!").has_value());
}

TEST(wave1_constant_time_equal) {
    ASSERT_TRUE(constant_time_hex_equal("abcdef", "abcdef"));
    ASSERT_FALSE(constant_time_hex_equal("abcdef", "abcdee"));
    ASSERT_FALSE(constant_time_hex_equal("abcdef", "abcde"));
    ASSERT_TRUE(constant_time_hex_equal("", ""));
}

#ifdef DENDRON_USE_TELOS
TEST(wave1_telos_hash_and_checked_arith) {
    // DJB2 parity including high-bit UTF-8 bytes
    const char hi_bytes[] = {'a', static_cast<char>(0x80), static_cast<char>(0xFF), 'Z'};
    std::string_view hi_sv(hi_bytes, sizeof(hi_bytes));
    ASSERT_EQ(dendron_djb2_hash(as_slice("")), djb2_hash(""));
    ASSERT_EQ(dendron_djb2_hash(as_slice("core.logic.all_of")), djb2_hash("core.logic.all_of"));
    ASSERT_EQ(dendron_djb2_hash(as_slice(hi_sv)), djb2_hash(hi_sv));

    // Checked i64 arithmetic boundary checks
    int64_t out = 0;
    telos_mut_slice_i64 out_s{&out, 1};
    constexpr int64_t kMax = std::numeric_limits<int64_t>::max();
    constexpr int64_t kMin = std::numeric_limits<int64_t>::min();

    ASSERT_EQ(dendron_checked_add_i64(kMax, 1, out_s), 0);
    ASSERT_EQ(dendron_checked_add_i64(kMin, -1, out_s), 0);
    ASSERT_EQ(dendron_checked_add_i64(100, -42, out_s), 1);
    ASSERT_EQ(out, 58);

    ASSERT_EQ(dendron_checked_sub_i64(kMin, 1, out_s), 0);
    ASSERT_EQ(dendron_checked_sub_i64(kMax, -1, out_s), 0);
    ASSERT_EQ(dendron_checked_sub_i64(10, 25, out_s), 1);
    ASSERT_EQ(out, -15);

    ASSERT_EQ(dendron_checked_mul_i64(kMin, -1, out_s), 0);
    ASSERT_EQ(dendron_checked_mul_i64(-1, kMin, out_s), 0);
    ASSERT_EQ(dendron_checked_mul_i64(kMax / 2 + 1, 2, out_s), 0);
    ASSERT_EQ(dendron_checked_mul_i64(-7, 6, out_s), 1);
    ASSERT_EQ(out, -42);

    ASSERT_EQ(dendron_checked_div_i64(10, 0, out_s), 0);
    ASSERT_EQ(dendron_checked_div_i64(kMin, -1, out_s), 0);
    ASSERT_EQ(dendron_checked_div_i64(-42, 6, out_s), 1);
    ASSERT_EQ(out, -7);

    ASSERT_EQ(dendron_checked_mod_i64(10, 0, out_s), 0);
    ASSERT_EQ(dendron_checked_mod_i64(kMin, -1, out_s), 0);
    ASSERT_EQ(dendron_checked_mod_i64(-43, 6, out_s), 1);
    ASSERT_EQ(out, -1);
}

TEST(wave1_telos_match_and_bundle_verify) {
    ASSERT_EQ(dendron_glob_match(as_slice("*.hipaa.*"), as_slice("pol.hipaa.open")), 1);
    ASSERT_EQ(dendron_glob_match(as_slice("a?c*"), as_slice("abcdef")), 1);
    ASSERT_EQ(dendron_glob_match(as_slice("a?c"), as_slice("abcd")), 0);
    ASSERT_EQ(dendron_glob_match(as_slice("*"), as_slice("")), 1);

    ASSERT_EQ(dendron_sql_like_match(as_slice("user\\_%"), as_slice("user_42"), static_cast<uint32_t>('\\')), 1);
    ASSERT_EQ(dendron_sql_like_match(as_slice("user\\_%"), as_slice("userX42"), static_cast<uint32_t>('\\')), 0);
    ASSERT_EQ(dendron_sql_like_match(as_slice("a_c%"), as_slice("abcdef"), 0), 1);

    ASSERT_EQ(dendron_levenshtein_bounded(as_slice("kitten"), as_slice("sitting"), 0), 3u);
    ASSERT_EQ(dendron_levenshtein_bounded(as_slice("Alpha"), as_slice("alpha"), 1), 0u);
    ASSERT_EQ(dendron_levenshtein_bounded(as_slice("Alpha"), as_slice("alpha"), 0), 1u);

    // Bundle lifecycle transitions: Revoked(3) is strictly absorbing
    ASSERT_EQ(dendron_bundle_status_transition_valid(0, 1), 1);
    ASSERT_EQ(dendron_bundle_status_transition_valid(1, 2), 1);
    ASSERT_EQ(dendron_bundle_status_transition_valid(0, 2), 0);
    ASSERT_EQ(dendron_bundle_status_transition_valid(2, 3), 1);
    ASSERT_EQ(dendron_bundle_status_transition_valid(3, 0), 0);
    ASSERT_EQ(dendron_bundle_status_transition_valid(3, 1), 0);
    ASSERT_EQ(dendron_bundle_status_transition_valid(3, 2), 0);
    ASSERT_EQ(dendron_bundle_status_transition_valid(3, 3), 0);

    // Bundle seal verification via Telos crypto
    std::string_view preimage = "dendron.synth.bundle.v1:payload";
    std::string_view secret = "super-secret-key";
    const std::string sha_sig = sha256_hex(preimage);
    const std::string hmac_sig = hmac_sha256_hex(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(secret.data()), secret.size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(preimage.data()), preimage.size()));
    ASSERT_EQ(dendron_bundle_verify_seal(0, as_slice(preimage), as_slice(""), as_slice(sha_sig)), 1);
    ASSERT_EQ(dendron_bundle_verify_seal(1, as_slice(preimage), as_slice(secret), as_slice(hmac_sig)), 1);
    ASSERT_EQ(dendron_bundle_verify_seal(1, as_slice(preimage), as_slice("wrong-key"), as_slice(hmac_sig)), 0);

    uint64_t fp = 0;
    telos_mut_slice_u64 fp_s{&fp, 1};
    ASSERT_EQ(dendron_parse_fingerprint_hex(as_slice("0x0123456789abcdef"), fp_s), 1);
    ASSERT_EQ(fp, 0x0123456789abcdefULL);
    ASSERT_EQ(dendron_parse_fingerprint_hex(as_slice("0x0123456789ABCDEF"), fp_s), 0);
}
#endif
