#include "dendron/synth.hpp"
#include "dendron/lens_lite3.hpp"
#include "test_main.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

using namespace dendron;
using namespace dendron::synth;

namespace {

std::span<const uint8_t> as_bytes(std::string_view sv) noexcept {
    return std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(sv.data()), sv.size());
}

}  // namespace

TEST(sha256_nist_vectors) {
    // Empty input
    ASSERT_EQ(sha256_hex(std::span<const uint8_t>{}),
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    ASSERT_EQ(sha256_hex(std::string_view{}),
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    // Single block "abc"
    ASSERT_EQ(sha256_hex(as_bytes("abc")),
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    ASSERT_EQ(sha256_hex(std::string_view{"abc"}),
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // Two-block NIST vector (56 bytes -> forces second padding block)
    const std::string_view two_block =
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    ASSERT_EQ(sha256_hex(two_block),
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    // Raw bytes match hex
    const auto raw = sha256_bytes(as_bytes("abc"));
    ASSERT_EQ(raw[0], 0xba);
    ASSERT_EQ(raw[1], 0x78);
    ASSERT_EQ(raw[31], 0xad);
}

TEST(hmac_sha256_rfc4231_vectors) {
    // RFC 4231 Test Case 1: key = 20 bytes of 0x0b, data = "Hi There"
    std::array<uint8_t, 20> key1{};
    key1.fill(0x0b);
    ASSERT_EQ(hmac_sha256_hex(key1, as_bytes("Hi There")),
              "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

    // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
    ASSERT_EQ(hmac_sha256_hex(as_bytes("Jefe"), as_bytes("what do ya want for nothing?")),
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    // RFC 4231 Test Case 6: >64-byte key (131 bytes of 0xaa)
    std::array<uint8_t, 131> key6{};
    key6.fill(0xaa);
    ASSERT_EQ(hmac_sha256_hex(key6, as_bytes("Test Using Larger Than Block-Size Key - Hash Key First")),
              "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
}

TEST(constant_time_and_base64_utils) {
    const std::array<uint8_t, 4> b1{1, 2, 3, 4};
    const std::array<uint8_t, 4> b2{1, 2, 3, 4};
    const std::array<uint8_t, 4> b3{1, 2, 3, 5};
    const std::array<uint8_t, 3> b4{1, 2, 3};

    ASSERT_TRUE(constant_time_equal(b1, b2));
    ASSERT_FALSE(constant_time_equal(b1, b3));
    ASSERT_FALSE(constant_time_equal(b1, b4));

    ASSERT_TRUE(constant_time_hex_equal("deadbeef0123", "deadbeef0123"));
    ASSERT_FALSE(constant_time_hex_equal("deadbeef0123", "deadbeef0124"));
    ASSERT_FALSE(constant_time_hex_equal("deadbeef0123", "deadbeef012"));
    ASSERT_FALSE(constant_time_hex_equal("deadbeef0123", "DEADBEEF0123"));

    // RFC 4648 base64 test vectors
    ASSERT_EQ(base64_encode(as_bytes("")), "");
    ASSERT_EQ(base64_encode(as_bytes("f")), "Zg==");
    ASSERT_EQ(base64_encode(as_bytes("fo")), "Zm8=");
    ASSERT_EQ(base64_encode(as_bytes("foo")), "Zm9v");
    ASSERT_EQ(base64_encode(as_bytes("foob")), "Zm9vYg==");
    ASSERT_EQ(base64_encode(as_bytes("fooba")), "Zm9vYmE=");
    ASSERT_EQ(base64_encode(as_bytes("foobar")), "Zm9vYmFy");

    // Roundtrip including arbitrary binary bytes 0x00..0xFF
    std::vector<uint8_t> all_bytes(256);
    for (size_t i = 0; i < 256; ++i) {
        all_bytes[i] = static_cast<uint8_t>(i);
    }
    const std::string encoded = base64_encode(all_bytes);
    const auto decoded = base64_decode(encoded);
    ASSERT_TRUE(decoded.has_value());
    ASSERT_EQ(*decoded, all_bytes);

    // Empty decode succeeds to empty vector
    const auto empty_dec = base64_decode("");
    ASSERT_TRUE(empty_dec.has_value());
    ASSERT_TRUE(empty_dec->empty());

    // Invalid base64 rejections
    ASSERT_FALSE(base64_decode("abc").has_value());      // bad length
    ASSERT_FALSE(base64_decode("Zm9$").has_value());     // illegal char
    ASSERT_FALSE(base64_decode("Z=== ").has_value());    // bad length / space
    ASSERT_FALSE(base64_decode("Z===").has_value());     // too many '='
    ASSERT_FALSE(base64_decode("=m9v").has_value());     // '=' in non-trailing position
    ASSERT_FALSE(base64_decode("Zh==").has_value());     // non-canonical padding bits (0x21 low 4 bits != 0)
    ASSERT_FALSE(base64_decode("Zm9=").has_value());     // non-canonical padding bits (low 2 bits != 0)
}

TEST(bundle_sealers_hmac_and_sha256) {
    const std::string_view payload = "dendron.synth.bundle.v1 test preimage";

    HmacSha256Sealer sealer("key-prod-1", "super-secret-key-material");
    ASSERT_TRUE(sealer.valid());
    ASSERT_TRUE(sealer.is_keyed());
    ASSERT_EQ(sealer.algorithm(), "hmac-sha256");
    ASSERT_EQ(sealer.key_id(), "key-prod-1");

    const std::string sig = sealer.seal(as_bytes(payload));
    ASSERT_EQ(sig.size(), 64u);
    ASSERT_TRUE(sealer.verify(as_bytes(payload), "key-prod-1", sig));

    // Wrong key_id fails
    ASSERT_FALSE(sealer.verify(as_bytes(payload), "key-other", sig));
    ASSERT_FALSE(sealer.verify(as_bytes(payload), "", sig));

    // Wrong secret fails
    HmacSha256Sealer wrong_secret("key-prod-1", "different-secret");
    ASSERT_FALSE(wrong_secret.verify(as_bytes(payload), "key-prod-1", sig));

    // Tampered payload fails
    ASSERT_FALSE(sealer.verify(as_bytes("dendron.synth.bundle.v1 test preimagX"), "key-prod-1", sig));

    // Tampered signature fails
    std::string bad_sig = sig;
    bad_sig[0] = (bad_sig[0] == '0') ? '1' : '0';
    ASSERT_FALSE(sealer.verify(as_bytes(payload), "key-prod-1", bad_sig));

    // Empty secret or empty key_id fails safely
    HmacSha256Sealer empty_secret("key-prod-1", "");
    ASSERT_FALSE(empty_secret.valid());
    ASSERT_TRUE(empty_secret.is_keyed());
    ASSERT_TRUE(empty_secret.seal(as_bytes(payload)).empty());
    ASSERT_FALSE(empty_secret.verify(as_bytes(payload), "key-prod-1", ""));
    ASSERT_FALSE(empty_secret.verify(as_bytes(payload), "key-prod-1", sig));

    HmacSha256Sealer empty_kid("", "some-secret");
    ASSERT_FALSE(empty_kid.valid());
    ASSERT_TRUE(empty_kid.seal(as_bytes(payload)).empty());
    ASSERT_FALSE(empty_kid.verify(as_bytes(payload), "", ""));

    // Moved-from sealer becomes invalid safely
    HmacSha256Sealer moved_sealer(std::move(sealer));
    ASSERT_TRUE(moved_sealer.valid());
    ASSERT_TRUE(moved_sealer.verify(as_bytes(payload), "key-prod-1", sig));
    ASSERT_FALSE(sealer.valid());
    ASSERT_FALSE(sealer.verify(as_bytes(payload), "key-prod-1", sig));
    ASSERT_FALSE(sealer.verify(as_bytes(payload), "", ""));

    // Unkeyed SHA-256 integrity sealer
    Sha256IntegritySealer unkeyed;
    ASSERT_FALSE(unkeyed.is_keyed());
    ASSERT_EQ(unkeyed.algorithm(), "sha256");
    ASSERT_TRUE(unkeyed.key_id().empty());
    const std::string unkeyed_sig = unkeyed.seal(as_bytes(payload));
    ASSERT_EQ(unkeyed_sig, sha256_hex(payload));
    ASSERT_TRUE(unkeyed.verify(as_bytes(payload), "", unkeyed_sig));
    ASSERT_FALSE(unkeyed.verify(as_bytes(payload), "non-empty-kid", unkeyed_sig));
    ASSERT_FALSE(unkeyed.verify(as_bytes("tampered"), "", unkeyed_sig));
}

TEST(synthesis_registry_profile_validation_and_updates) {
    SynthesisRegistry reg;
    auto schema = default_lens_schema();
    ASSERT_TRUE(schema != nullptr);

    // Empty name rejected
    {
        SynthesisProfile p;
        p.schema = schema;
        ASSERT_FALSE(reg.register_profile(p).ok());
    }

    // Null schema rejected
    {
        SynthesisProfile p;
        p.name = "null.schema";
        ASSERT_FALSE(reg.register_profile(p).ok());
    }

    // min_roots == 0 rejected
    {
        SynthesisProfile p;
        p.name = "bad.min_roots";
        p.schema = schema;
        p.min_roots = 0;
        p.max_roots = 1;
        ASSERT_FALSE(reg.register_profile(p).ok());
    }

    // min_roots > max_roots rejected
    {
        SynthesisProfile p;
        p.name = "bad.roots_order";
        p.schema = schema;
        p.min_roots = 3;
        p.max_roots = 2;
        ASSERT_FALSE(reg.register_profile(p).ok());
    }

    // auto_approve_verified rejected on StateMutating and Governance
    {
        SynthesisProfile p;
        p.name = "bad.auto.mut";
        p.schema = schema;
        p.trust_tier = TrustTier::StateMutating;
        p.auto_approve_verified = true;
        ASSERT_FALSE(reg.register_profile(p).ok());
    }
    {
        SynthesisProfile p;
        p.name = "bad.auto.gov";
        p.schema = schema;
        p.trust_tier = TrustTier::Governance;
        p.auto_approve_verified = true;
        ASSERT_FALSE(reg.register_profile(p).ok());
    }

    // CustomEnvelope rejected if missing custom_schema_builder or custom_envelope_codec
    {
        SynthesisProfile p;
        p.name = "bad.custom.none";
        p.artifact_kind = ArtifactKind::CustomEnvelope;
        p.schema = schema;
        ASSERT_FALSE(reg.register_profile(p).ok());
    }
    {
        SynthesisProfile p;
        p.name = "bad.custom.no_codec";
        p.artifact_kind = ArtifactKind::CustomEnvelope;
        p.schema = schema;
        p.custom_schema_builder = [](const SynthesisProfile&, const JsonSchemaOptions&, std::string_view) {
            return Result<std::string>::success("{}");
        };
        ASSERT_FALSE(reg.register_profile(p).ok());
    }
    {
        SynthesisProfile p;
        p.name = "bad.custom.no_builder";
        p.artifact_kind = ArtifactKind::CustomEnvelope;
        p.schema = schema;
        p.custom_envelope_codec = [](const SynthesisProfile&, std::string_view,
                                     std::span<const uint8_t>, const ActiveTypeRegistry*) {
            return CustomEnvelopeDecodeResult{};
        };
        ASSERT_FALSE(reg.register_profile(p).ok());
    }

    // Unknown op in allowed_ops rejected
    {
        SynthesisProfile p;
        p.name = "bad.allowed_op";
        p.schema = schema;
        p.allowed_ops = {"core.literal.bool", "nonexistent.op"};
        ASSERT_FALSE(reg.register_profile(p).ok());
    }

    // Valid PureReadOnly profile succeeds
    SynthesisProfile pred;
    pred.name = "test.pred.v1";
    pred.description = "Pure predicate";
    pred.schema = schema;
    pred.allowed_ops = {"core.literal.bool", "lite3.lens.get"};
    pred.allowed_root_categories = {NodeCategory::Expr};
    pred.expected_root_type = kTypeBool;
    pred.trust_tier = TrustTier::PureReadOnly;
    pred.auto_approve_verified = true;
    ASSERT_TRUE(reg.register_profile(pred).ok());

    // Duplicate registration rejected
    ASSERT_FALSE(reg.register_profile(pred).ok());

    // Valid CustomEnvelope profile succeeds
    SynthesisProfile custom;
    custom.name = "test.custom.v1";
    custom.artifact_kind = ArtifactKind::CustomEnvelope;
    custom.schema = schema;
    custom.trust_tier = TrustTier::Governance;
    custom.auto_approve_verified = false;
    custom.custom_schema_builder = [](const SynthesisProfile&, const JsonSchemaOptions&, std::string_view) {
        return Result<std::string>::success("{}");
    };
    custom.custom_envelope_codec = [](const SynthesisProfile&, std::string_view,
                                      std::span<const uint8_t>, const ActiveTypeRegistry*) {
        return CustomEnvelopeDecodeResult{};
    };
    ASSERT_TRUE(reg.register_profile(custom).ok());

    // find & list work cleanly (deterministic sorted order)
    ASSERT_EQ(reg.size(), 2u);
    auto found_before = reg.find("test.pred.v1");
    ASSERT_TRUE(found_before != nullptr);
    ASSERT_EQ(found_before->name, "test.pred.v1");
    ASSERT_TRUE(found_before->formal_verifier == nullptr);
    ASSERT_TRUE(reg.find("missing.profile") == nullptr);

    const auto listed = reg.list();
    ASSERT_EQ(listed.size(), 2u);
    ASSERT_EQ(listed[0]->name, "test.custom.v1");
    ASSERT_EQ(listed[1]->name, "test.pred.v1");

    // set_formal_verifier fails for unknown profile
    ASSERT_FALSE(reg.set_formal_verifier("unknown.profile", nullptr).ok());

    // set_formal_verifier updates atomically without mutating previously fetched const snapshot
    FormalVerifierHook hook = [](const SynthesisProfile&,
                                 const CompiledArtifact&,
                                 const std::vector<SafetyInvariantSpec>&,
                                 uint32_t,
                                 const ActiveTypeRegistry*,
                                 const ActiveType*) {
        return std::vector<ProofCheckResult>{};
    };
    ASSERT_TRUE(reg.set_formal_verifier("test.pred.v1", hook).ok());
    auto found_after = reg.find("test.pred.v1");
    ASSERT_TRUE(found_after != nullptr);
    ASSERT_NE(found_before.get(), found_after.get());
    ASSERT_TRUE(found_before->formal_verifier == nullptr);
    ASSERT_TRUE(found_after->formal_verifier != nullptr);

    // clear_schema_cache works cleanly
    reg.clear_schema_cache();

    // replace_profile updates valid profile and rejects invalid replacement
    SynthesisProfile updated_pred = pred;
    updated_pred.description = "Updated predicate";
    ASSERT_TRUE(reg.replace_profile(updated_pred).ok());
    ASSERT_EQ(reg.find("test.pred.v1")->description, "Updated predicate");

    SynthesisProfile bad_replace = pred;
    bad_replace.min_roots = 0;
    ASSERT_FALSE(reg.replace_profile(bad_replace).ok());
    ASSERT_EQ(reg.find("test.pred.v1")->description, "Updated predicate");
}
