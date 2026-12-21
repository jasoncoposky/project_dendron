#include "dendron/synth.hpp"
#include "dendron/active_lite3.hpp"
#include "dendron/dialects.hpp"
#include "dendron/lens_lite3.hpp"
#include "json.hpp"
#include "test_main.hpp"

#include <algorithm>
#include <array>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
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

namespace {

std::string format_fp_hex(uint64_t fp) {
    char buf[20];
    std::snprintf(buf, sizeof(buf), "0x%016" PRIx64, fp);
    return std::string(buf);
}

std::vector<std::string> read_str_array(const lite3cpp::Buffer& buf, size_t arr_ofs) {
    const auto view = buf.view();
    const uint32_t n = view.arr_size(arr_ofs);
    std::vector<std::string> out;
    out.reserve(n);
    for (uint32_t i = 0; i < n; ++i) {
        auto s = buf.arr_try_get_str(arr_ofs, i);
        if (s.has_value()) {
            out.emplace_back(*s);
        }
    }
    return out;
}

std::vector<std::string> read_ref_array(const lite3cpp::Buffer& buf, size_t arr_ofs) {
    const auto view = buf.view();
    const uint32_t n = view.arr_size(arr_ofs);
    std::vector<std::string> out;
    out.reserve(n);
    for (uint32_t i = 0; i < n; ++i) {
        auto obj = buf.arr_try_get_obj(arr_ofs, i);
        if (obj.has_value()) {
            auto ref = buf.try_get_str(*obj, lite3cpp::HashedKey("$ref"));
            if (ref.has_value()) {
                out.emplace_back(*ref);
            }
        }
    }
    return out;
}

bool contains_str(const std::vector<std::string>& vec, std::string_view needle) {
    return std::find(vec.begin(), vec.end(), needle) != vec.end();
}

void collect_refs_recursive(const lite3cpp::Buffer& buf,
                            size_t ofs,
                            bool is_arr,
                            std::vector<std::string>& out) {
    const auto view = buf.view();
    if (is_arr) {
        const uint32_t n = view.arr_size(ofs);
        for (uint32_t i = 0; i < n; ++i) {
            const auto t = buf.arr_get_type(ofs, i);
            if (t == lite3cpp::Type::Object) {
                if (auto sub = buf.arr_try_get_obj(ofs, i)) {
                    collect_refs_recursive(buf, *sub, false, out);
                }
            } else if (t == lite3cpp::Type::Array) {
                if (auto sub = buf.arr_try_get_arr(ofs, i)) {
                    collect_refs_recursive(buf, *sub, true, out);
                }
            }
        }
        return;
    }

    for (auto it = view.begin(ofs); it != view.end(ofs); ++it) {
        const std::string_view k = it->key;
        const lite3cpp::HashedKey hk(k);
        if (k == "$ref" && it->value_type == lite3cpp::Type::String) {
            if (auto s = buf.try_get_str(ofs, hk)) {
                out.emplace_back(*s);
            }
        } else if (it->value_type == lite3cpp::Type::Object) {
            if (auto sub = buf.try_get_obj(ofs, hk)) {
                collect_refs_recursive(buf, *sub, false, out);
            }
        } else if (it->value_type == lite3cpp::Type::Array) {
            if (auto sub = buf.try_get_arr(ofs, hk)) {
                collect_refs_recursive(buf, *sub, true, out);
            }
        }
    }
}

std::shared_ptr<const ActiveType> make_sample_active_type(const std::shared_ptr<const Schema>& schema,
                                                          bool include_computed_prop = true) {
    ActiveTypeDef def;
    def.name = include_computed_prop ? "billing.Invoice" : "billing.PlainInvoice";
    def.version = "1";
    def.fields = {
        FieldSpec{"amount", kTypeInt64, true, {}, 0, std::nullopt, std::nullopt, std::nullopt},
        FieldSpec{"status", kTypeString, true, {"draft", "paid"}, std::nullopt, std::nullopt, std::nullopt, std::nullopt},
        FieldSpec{"meta.region", kTypeString, false, {}, std::nullopt, std::nullopt, std::nullopt, std::nullopt},
    };

    if (include_computed_prop) {
        // Computed property: is_high = (lite3.lens.get("amount") > 100)
        AstBuilder b;
        b.set_schema_fingerprint(schema->fingerprint());
        const NodeId get_amt = b.node(*schema->find_op("lite3.lens.get"), NodeCategory::Expr)
                                   .attr("path", Value::from_string("amount"))
                                   .build();
        const NodeId lit_100 = b.node(*schema->find_op("core.literal.i64"), NodeCategory::Expr)
                                   .attr("value", Value::from_i64(100))
                                   .build();
        const NodeId gt = b.node(*schema->find_op("core.cmp.gt"), NodeCategory::Expr)
                              .child(get_amt)
                              .child(lit_100)
                              .build();
        b.add_root(gt);
        def.properties.emplace_back("is_high", b.finish());
    }

    auto compiled = ActiveType::compile(def, nullptr, schema);
    if (!compiled.ok()) {
        std::fprintf(stderr, "make_sample_active_type failed to compile ActiveType\n");
        std::abort();
    }
    return compiled.value();
}

bool defs_form_valid_acyclic_dag(const lite3cpp::Buffer& parsed,
                                 size_t defs_ofs,
                                 std::unordered_map<std::string, std::vector<std::string>>& graph) {
    graph.clear();
    const auto view = parsed.view();
    constexpr std::string_view kDefsPrefix = "#/$defs/";
    for (auto it = view.begin(defs_ofs); it != view.end(defs_ofs); ++it) {
        const std::string def_name(it->key);
        const auto def_obj = parsed.try_get_obj(defs_ofs, lite3cpp::HashedKey(it->key));
        if (!def_obj.has_value()) {
            return false;
        }
        std::vector<std::string> raw_refs;
        collect_refs_recursive(parsed, *def_obj, false, raw_refs);
        std::vector<std::string> targets;
        for (const std::string& ref : raw_refs) {
            if (ref.rfind(kDefsPrefix, 0) != 0) {
                return false;
            }
            const std::string target = ref.substr(kDefsPrefix.size());
            if (!parsed.try_get_obj(defs_ofs, lite3cpp::HashedKey(target)).has_value()) {
                return false;
            }
            targets.push_back(target);
        }
        graph.emplace(def_name, std::move(targets));
    }

    // 3-color DFS cycle detection: 0 = unvisited, 1 = visiting, 2 = done
    std::unordered_map<std::string, int> color;
    std::function<bool(const std::string&)> has_cycle = [&](const std::string& node) -> bool {
        color[node] = 1;
        auto it = graph.find(node);
        if (it != graph.end()) {
            for (const std::string& nxt : it->second) {
                const int c = color[nxt];
                if (c == 1) return true;
                if (c == 0 && has_cycle(nxt)) return true;
            }
        }
        color[node] = 2;
        return false;
    };
    for (const auto& [name, _] : graph) {
        if (color[name] == 0 && has_cycle(name)) {
            return false;
        }
    }
    return true;
}

SynthesisProfile make_predicate_profile(const std::shared_ptr<const Schema>& schema) {
    SynthesisProfile prof;
    prof.name = "test.predicate.v1";
    prof.description = "Pure read-only record predicate";
    prof.artifact_kind = ArtifactKind::AstModule;
    prof.schema = schema;
    prof.allowed_ops = {
        "core.literal.null",
        "core.literal.bool",
        "core.literal.i64",
        "core.literal.f64",
        "core.literal.str",
        "core.literal.list",
        "core.logic.all_of",
        "core.logic.any_of",
        "core.logic.not",
        "core.logic.ite",
        "core.cmp.eq",
        "core.cmp.neq",
        "core.cmp.lt",
        "core.cmp.lte",
        "core.cmp.gt",
        "core.cmp.gte",
        "core.cmp.in",
        "core.cmp.prefix",
        "core.cmp.between",
        "lite3.lens.get",
        "lite3.lens.has",
        "lite3.lens.ctx_get",
        "lite3.active.prop",
    };
    prof.denied_ops = {"lite3.lens.set", "core.control.for_each"};
    prof.allowed_root_categories = {NodeCategory::Expr};
    prof.expected_root_type = kTypeBool;
    prof.min_roots = 1;
    prof.max_roots = 1;
    prof.trust_tier = TrustTier::PureReadOnly;
    prof.auto_approve_verified = true;
    return prof;
}

}  // namespace

TEST(json_schema_pure_predicate_ast_module) {
    auto schema = default_active_schema();
    SynthesisProfile pred = make_predicate_profile(schema);

    // effective_ops excludes lite3.active.prop when target_active_type == nullptr
    const auto ops_unbound = effective_ops(pred, nullptr);
    ASSERT_GT(ops_unbound.size(), 10u);
    auto has_op = [](const std::vector<const OpDef*>& ops, std::string_view name) {
        for (const OpDef* o : ops) {
            if (o->name == name) return true;
        }
        return false;
    };
    ASSERT_TRUE(has_op(ops_unbound, "lite3.lens.get"));
    ASSERT_TRUE(has_op(ops_unbound, "lite3.lens.has"));
    ASSERT_TRUE(has_op(ops_unbound, "lite3.lens.ctx_get"));
    ASSERT_FALSE(has_op(ops_unbound, "lite3.active.prop"));
    ASSERT_FALSE(has_op(ops_unbound, "lite3.lens.set"));
    ASSERT_FALSE(has_op(ops_unbound, "core.control.for_each"));

    // Strict mode, allow_omit_fingerprint = true
    JsonSchemaOptions opts;
    opts.strict_mode = true;
    opts.allow_omit_fingerprint = true;
    opts.include_descriptions = true;

    auto res = export_json_schema(pred, opts);
    ASSERT_TRUE(res.ok());

    const lite3cpp::Buffer parsed = lite3cpp::lite3_json::from_json_string(res.value());
    ASSERT_EQ(*parsed.try_get_str(0, lite3cpp::HashedKey("$schema")),
              "https://json-schema.org/draft/2020-12/schema");
    ASSERT_EQ(*parsed.try_get_str(0, lite3cpp::HashedKey("type")), "object");
    ASSERT_EQ(*parsed.try_get_bool(0, lite3cpp::HashedKey("additionalProperties")), false);

    // Top-level required omits schema_fingerprint when allow_omit_fingerprint == true
    const auto req_arr = parsed.try_get_arr(0, lite3cpp::HashedKey("required"));
    ASSERT_TRUE(req_arr.has_value());
    const auto req_fields = read_str_array(parsed, *req_arr);
    ASSERT_EQ(req_fields.size(), 1u);
    ASSERT_EQ(req_fields[0], "roots");

    // Top-level properties.schema_fingerprint.const matches canonical 0x<16-hex>
    const auto top_props = parsed.try_get_obj(0, lite3cpp::HashedKey("properties"));
    ASSERT_TRUE(top_props.has_value());
    const auto fp_prop = parsed.try_get_obj(*top_props, lite3cpp::HashedKey("schema_fingerprint"));
    ASSERT_TRUE(fp_prop.has_value());
    ASSERT_EQ(*parsed.try_get_str(*fp_prop, lite3cpp::HashedKey("const")),
              format_fp_hex(schema->fingerprint()));

    // Check stratified $defs buckets
    const auto defs_ofs = parsed.try_get_obj(0, lite3cpp::HashedKey("$defs"));
    ASSERT_TRUE(defs_ofs.has_value());

    const auto expr_bool = parsed.try_get_obj(*defs_ofs, lite3cpp::HashedKey("Expr_Bool"));
    ASSERT_TRUE(expr_bool.has_value());
    ASSERT_TRUE(parsed.try_get_obj(*defs_ofs, lite3cpp::HashedKey("Expr_Int64")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*defs_ofs, lite3cpp::HashedKey("Expr_String")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*defs_ofs, lite3cpp::HashedKey("Expr_Any")).has_value());

    // Strict mode uses anyOf (not oneOf)
    const auto bool_any_of = parsed.try_get_arr(*expr_bool, lite3cpp::HashedKey("anyOf"));
    ASSERT_TRUE(bool_any_of.has_value());
    ASSERT_FALSE(parsed.try_get_arr(*expr_bool, lite3cpp::HashedKey("oneOf")).has_value());

    const auto bool_refs = read_ref_array(parsed, *bool_any_of);
    ASSERT_TRUE(contains_str(bool_refs, "#/$defs/op_core_cmp_eq"));
    ASSERT_TRUE(contains_str(bool_refs, "#/$defs/op_core_literal_bool"));
    ASSERT_TRUE(contains_str(bool_refs, "#/$defs/op_lite3_lens_get"));
    ASSERT_TRUE(contains_str(bool_refs, "#/$defs/op_lite3_lens_has"));
    ASSERT_TRUE(contains_str(bool_refs, "#/$defs/op_lite3_lens_ctx_get"));
    ASSERT_FALSE(contains_str(bool_refs, "#/$defs/op_core_literal_i64"));
    ASSERT_FALSE(contains_str(bool_refs, "#/$defs/op_core_literal_str"));

    // Denied ops and unbound lite3.active.prop are absent from $defs
    ASSERT_FALSE(parsed.try_get_obj(*defs_ofs, lite3cpp::HashedKey("op_lite3_lens_set")).has_value());
    ASSERT_FALSE(parsed.try_get_obj(*defs_ofs, lite3cpp::HashedKey("op_core_control_for_each")).has_value());
    ASSERT_FALSE(parsed.try_get_obj(*defs_ofs, lite3cpp::HashedKey("op_lite3_active_prop")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*defs_ofs, lite3cpp::HashedKey("op_lite3_lens_ctx_get")).has_value());

    // Descriptions emitted when include_descriptions == true
    ASSERT_TRUE(parsed.try_get_str(0, lite3cpp::HashedKey("description")).has_value());
    const auto strict_lens_get = parsed.try_get_obj(*defs_ofs, lite3cpp::HashedKey("op_lite3_lens_get"));
    ASSERT_TRUE(strict_lens_get.has_value());
    ASSERT_TRUE(parsed.try_get_str(*strict_lens_get, lite3cpp::HashedKey("description")).has_value());

    // Non-strict mode with allow_omit_fingerprint = false and include_descriptions = false
    JsonSchemaOptions loose_opts;
    loose_opts.strict_mode = false;
    loose_opts.allow_omit_fingerprint = false;
    loose_opts.include_descriptions = false;

    auto loose_res = export_json_schema(pred, loose_opts);
    ASSERT_TRUE(loose_res.ok());
    const lite3cpp::Buffer loose_buf = lite3cpp::lite3_json::from_json_string(loose_res.value());
    ASSERT_FALSE(loose_buf.try_get_bool(0, lite3cpp::HashedKey("additionalProperties")).has_value());
    ASSERT_FALSE(loose_buf.try_get_str(0, lite3cpp::HashedKey("description")).has_value());

    const auto loose_req = read_str_array(loose_buf, *loose_buf.try_get_arr(0, lite3cpp::HashedKey("required")));
    ASSERT_TRUE(contains_str(loose_req, "version"));
    ASSERT_TRUE(contains_str(loose_req, "schema_fingerprint"));
    ASSERT_TRUE(contains_str(loose_req, "dialects"));
    ASSERT_TRUE(contains_str(loose_req, "roots"));

    const auto loose_defs = loose_buf.try_get_obj(0, lite3cpp::HashedKey("$defs"));
    ASSERT_TRUE(loose_defs.has_value());
    const auto loose_lens_get = loose_buf.try_get_obj(*loose_defs, lite3cpp::HashedKey("op_lite3_lens_get"));
    ASSERT_TRUE(loose_lens_get.has_value());
    ASSERT_FALSE(loose_buf.try_get_str(*loose_lens_get, lite3cpp::HashedKey("description")).has_value());
    const auto loose_expr_bool = loose_buf.try_get_obj(*loose_defs, lite3cpp::HashedKey("Expr_Bool"));
    ASSERT_TRUE(loose_expr_bool.has_value());
    ASSERT_TRUE(loose_buf.try_get_arr(*loose_expr_bool, lite3cpp::HashedKey("oneOf")).has_value());
    ASSERT_FALSE(loose_buf.try_get_arr(*loose_expr_bool, lite3cpp::HashedKey("anyOf")).has_value());
}

TEST(json_schema_bounded_depth_unrolling_acyclic) {
    auto schema = default_active_schema();
    SynthesisProfile pred = make_predicate_profile(schema);

    // Reject absurd depth (> 16)
    {
        JsonSchemaOptions bad_opts;
        bad_opts.max_inline_depth = 17;
        ASSERT_FALSE(export_json_schema(pred, bad_opts).ok());
    }

    // max_inline_depth = 2 produces a strictly acyclic DAG with leaf-only depth 2
    JsonSchemaOptions opts;
    opts.strict_mode = true;
    opts.max_inline_depth = 2;

    auto res = export_json_schema(pred, opts);
    ASSERT_TRUE(res.ok());

    const lite3cpp::Buffer parsed = lite3cpp::lite3_json::from_json_string(res.value());
    const auto defs_ofs = parsed.try_get_obj(0, lite3cpp::HashedKey("$defs"));
    ASSERT_TRUE(defs_ofs.has_value());

    std::unordered_map<std::string, std::vector<std::string>> graph;
    ASSERT_TRUE(defs_form_valid_acyclic_dag(parsed, *defs_ofs, graph));

    // Depth-2 buckets ONLY reference leaf ops, and every d2_op_* has 0 outgoing $refs
    constexpr std::string_view kDefsPrefix = "#/$defs/";
    const auto d2_bool = parsed.try_get_obj(*defs_ofs, lite3cpp::HashedKey("d2_Expr_Bool"));
    ASSERT_TRUE(d2_bool.has_value());
    const auto d2_refs = read_ref_array(parsed, *parsed.try_get_arr(*d2_bool, lite3cpp::HashedKey("anyOf")));
    ASSERT_TRUE(contains_str(d2_refs, "#/$defs/d2_op_core_literal_bool"));
    ASSERT_TRUE(contains_str(d2_refs, "#/$defs/d2_op_lite3_lens_get"));
    ASSERT_TRUE(contains_str(d2_refs, "#/$defs/d2_op_lite3_lens_has"));
    ASSERT_FALSE(contains_str(d2_refs, "#/$defs/d2_op_core_cmp_eq"));
    ASSERT_FALSE(contains_str(d2_refs, "#/$defs/d2_op_core_logic_not"));

    for (const std::string& ref : d2_refs) {
        const std::string leaf_def = ref.substr(kDefsPrefix.size());
        ASSERT_TRUE(graph[leaf_def].empty());
    }

    // ActiveTypeSpec with max_inline_depth = 2 also forms an acyclic DAG with alias buckets
    {
        SynthesisProfile at_prof;
        at_prof.name = "test.active_type.unrolled";
        at_prof.artifact_kind = ArtifactKind::ActiveTypeSpec;
        at_prof.schema = schema;
        auto at_res = export_json_schema(at_prof, opts);
        ASSERT_TRUE(at_res.ok());
        const lite3cpp::Buffer at_buf = lite3cpp::lite3_json::from_json_string(at_res.value());
        const auto at_defs = at_buf.try_get_obj(0, lite3cpp::HashedKey("$defs"));
        ASSERT_TRUE(at_defs.has_value());
        std::unordered_map<std::string, std::vector<std::string>> at_graph;
        ASSERT_TRUE(defs_form_valid_acyclic_dag(at_buf, *at_defs, at_graph));

        const auto expr_alias = at_buf.try_get_obj(*at_defs, lite3cpp::HashedKey("Expr_Bool"));
        ASSERT_TRUE(expr_alias.has_value());
        ASSERT_EQ(*at_buf.try_get_str(*expr_alias, lite3cpp::HashedKey("$ref")), "#/$defs/d0_Expr_Bool");
        const auto stmt_alias = at_buf.try_get_obj(*at_defs, lite3cpp::HashedKey("Stmt_Any"));
        ASSERT_TRUE(stmt_alias.has_value());
        ASSERT_EQ(*at_buf.try_get_str(*stmt_alias, lite3cpp::HashedKey("$ref")), "#/$defs/d0_Stmt_Any");
    }

    // CustomEnvelope with max_inline_depth = 2 receives acyclic DAG $defs with unprefixed aliases
    {
        SynthesisProfile custom_prof;
        custom_prof.name = "test.custom.unrolled";
        custom_prof.artifact_kind = ArtifactKind::CustomEnvelope;
        custom_prof.schema = schema;
        custom_prof.custom_schema_builder = [](const SynthesisProfile&,
                                               const JsonSchemaOptions&,
                                               std::string_view defs_json) {
            return Result<std::string>::success(
                R"({"$schema":"https://json-schema.org/draft/2020-12/schema","$defs":)" +
                std::string(defs_json) + "}");
        };
        auto c_res = export_json_schema(custom_prof, opts);
        ASSERT_TRUE(c_res.ok());
        const lite3cpp::Buffer c_buf = lite3cpp::lite3_json::from_json_string(c_res.value());
        const auto c_defs = c_buf.try_get_obj(0, lite3cpp::HashedKey("$defs"));
        ASSERT_TRUE(c_defs.has_value());
        std::unordered_map<std::string, std::vector<std::string>> c_graph;
        ASSERT_TRUE(defs_form_valid_acyclic_dag(c_buf, *c_defs, c_graph));
        const auto stmt_alias = c_buf.try_get_obj(*c_defs, lite3cpp::HashedKey("Stmt_Any"));
        ASSERT_TRUE(stmt_alias.has_value());
        ASSERT_EQ(*c_buf.try_get_str(*stmt_alias, lite3cpp::HashedKey("$ref")), "#/$defs/d0_Stmt_Any");
    }
}

TEST(json_schema_target_active_type_enum_narrowing) {
    auto schema = default_active_schema();
    auto active_type = make_sample_active_type(schema);
    SynthesisProfile pred = make_predicate_profile(schema);

    // effective_ops includes lite3.active.prop when bound to target_active_type
    const auto ops_bound = effective_ops(pred, active_type.get());
    bool found_prop = false;
    for (const OpDef* o : ops_bound) {
        if (o->name == "lite3.active.prop") {
            found_prop = true;
            break;
        }
    }
    ASSERT_TRUE(found_prop);

    JsonSchemaOptions opts;
    opts.strict_mode = true;
    opts.target_active_type = active_type.get();

    auto res = export_json_schema(pred, opts);
    ASSERT_TRUE(res.ok());

    const lite3cpp::Buffer parsed = lite3cpp::lite3_json::from_json_string(res.value());
    const auto defs = parsed.try_get_obj(0, lite3cpp::HashedKey("$defs"));
    ASSERT_TRUE(defs.has_value());

    auto get_attr_enum = [](const lite3cpp::Buffer& buf,
                            size_t defs_ofs,
                            std::string_view op_def_name,
                            std::string_view attr_name) -> std::optional<std::vector<std::string>> {
        const auto op_obj = buf.try_get_obj(defs_ofs, lite3cpp::HashedKey(op_def_name));
        if (!op_obj.has_value()) return std::nullopt;
        const auto props = buf.try_get_obj(*op_obj, lite3cpp::HashedKey("properties"));
        if (!props.has_value()) return std::nullopt;
        const auto attrs = buf.try_get_obj(*props, lite3cpp::HashedKey("attrs"));
        if (!attrs.has_value()) return std::nullopt;
        const auto attr_props = buf.try_get_obj(*attrs, lite3cpp::HashedKey("properties"));
        if (!attr_props.has_value()) return std::nullopt;
        const auto attr_obj = buf.try_get_obj(*attr_props, lite3cpp::HashedKey(attr_name));
        if (!attr_obj.has_value()) return std::nullopt;
        const auto enum_arr = buf.try_get_arr(*attr_obj, lite3cpp::HashedKey("enum"));
        if (!enum_arr.has_value()) return std::nullopt;
        return read_str_array(buf, *enum_arr);
    };

    // lite3.lens.get and lite3.lens.has narrow their "path" attribute to declared fields
    const auto get_enum = get_attr_enum(parsed, *defs, "op_lite3_lens_get", "path");
    ASSERT_TRUE(get_enum.has_value());
    ASSERT_EQ(get_enum->size(), 3u);
    ASSERT_EQ((*get_enum)[0], "amount");
    ASSERT_EQ((*get_enum)[1], "status");
    ASSERT_EQ((*get_enum)[2], "meta.region");

    const auto has_enum = get_attr_enum(parsed, *defs, "op_lite3_lens_has", "path");
    ASSERT_TRUE(has_enum.has_value());
    ASSERT_EQ(*has_enum, *get_enum);

    // lite3.active.prop narrows its "name" attribute to declared computed properties
    const auto prop_enum = get_attr_enum(parsed, *defs, "op_lite3_active_prop", "name");
    ASSERT_TRUE(prop_enum.has_value());
    ASSERT_EQ(prop_enum->size(), 1u);
    ASSERT_EQ((*prop_enum)[0], "is_high");

    // Property-less ActiveType still narrows field paths but excludes lite3.active.prop
    auto plain_active = make_sample_active_type(schema, /*include_computed_prop=*/false);
    const auto ops_plain = effective_ops(pred, plain_active.get());
    bool found_prop_plain = false;
    for (const OpDef* o : ops_plain) {
        if (o->name == "lite3.active.prop") {
            found_prop_plain = true;
            break;
        }
    }
    ASSERT_FALSE(found_prop_plain);

    JsonSchemaOptions plain_opts;
    plain_opts.strict_mode = true;
    plain_opts.target_active_type = plain_active.get();
    auto plain_res = export_json_schema(pred, plain_opts);
    ASSERT_TRUE(plain_res.ok());
    const lite3cpp::Buffer plain_buf = lite3cpp::lite3_json::from_json_string(plain_res.value());
    const auto plain_defs = plain_buf.try_get_obj(0, lite3cpp::HashedKey("$defs"));
    ASSERT_TRUE(plain_defs.has_value());
    ASSERT_FALSE(plain_buf.try_get_obj(*plain_defs, lite3cpp::HashedKey("op_lite3_active_prop")).has_value());
    const auto plain_get_enum = get_attr_enum(plain_buf, *plain_defs, "op_lite3_lens_get", "path");
    ASSERT_TRUE(plain_get_enum.has_value());
    ASSERT_EQ(*plain_get_enum, *get_enum);
}

TEST(json_schema_active_type_spec_envelope) {
    auto schema = default_active_schema();
    SynthesisProfile prof;
    prof.name = "test.active_type.v1";
    prof.description = "ActiveType specification";
    prof.artifact_kind = ArtifactKind::ActiveTypeSpec;
    prof.schema = schema;
    prof.trust_tier = TrustTier::StateMutating;

    // ActiveTypeSpec allows lite3.active.prop even when target_active_type == nullptr
    const auto ops = effective_ops(prof, nullptr);
    bool has_active_prop = false;
    for (const OpDef* o : ops) {
        if (o->name == "lite3.active.prop") {
            has_active_prop = true;
            break;
        }
    }
    ASSERT_TRUE(has_active_prop);

    auto res = export_json_schema(prof, JsonSchemaOptions{});
    ASSERT_TRUE(res.ok());

    const lite3cpp::Buffer parsed = lite3cpp::lite3_json::from_json_string(res.value());
    ASSERT_EQ(*parsed.try_get_str(0, lite3cpp::HashedKey("$schema")),
              "https://json-schema.org/draft/2020-12/schema");

    const auto props = parsed.try_get_obj(0, lite3cpp::HashedKey("properties"));
    ASSERT_TRUE(props.has_value());
    ASSERT_TRUE(parsed.try_get_obj(*props, lite3cpp::HashedKey("name")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*props, lite3cpp::HashedKey("version")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*props, lite3cpp::HashedKey("description")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*props, lite3cpp::HashedKey("mixins")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*props, lite3cpp::HashedKey("fields")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*props, lite3cpp::HashedKey("invariants")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*props, lite3cpp::HashedKey("properties")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*props, lite3cpp::HashedKey("transition_guards")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*props, lite3cpp::HashedKey("constructor")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*props, lite3cpp::HashedKey("methods")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*props, lite3cpp::HashedKey("migrations")).has_value());

    // Check invariants/guards reference Expr_Bool AST, properties reference Expr_Any AST, methods reference Stmt_Any AST
    const auto defs = parsed.try_get_obj(0, lite3cpp::HashedKey("$defs"));
    ASSERT_TRUE(defs.has_value());
    ASSERT_TRUE(parsed.try_get_obj(*defs, lite3cpp::HashedKey("Expr_Bool")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*defs, lite3cpp::HashedKey("Expr_Any")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*defs, lite3cpp::HashedKey("Stmt_Any")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*defs, lite3cpp::HashedKey("op_lite3_active_prop")).has_value());

    auto assert_ast_wrapper_ref = [&](std::string_view wrapper_name, std::string_view expected_ref) {
        const auto w = parsed.try_get_obj(*defs, lite3cpp::HashedKey(wrapper_name));
        ASSERT_TRUE(w.has_value());
        const auto wp = parsed.try_get_obj(*w, lite3cpp::HashedKey("properties"));
        ASSERT_TRUE(wp.has_value());
        const auto roots = parsed.try_get_obj(*wp, lite3cpp::HashedKey("roots"));
        ASSERT_TRUE(roots.has_value());
        const auto items = parsed.try_get_obj(*roots, lite3cpp::HashedKey("items"));
        ASSERT_TRUE(items.has_value());
        ASSERT_EQ(*parsed.try_get_str(*items, lite3cpp::HashedKey("$ref")), expected_ref);

        // Embedded AstModule wrappers must always require "version" and "roots" for ActiveType::compile_json
        const auto req = parsed.try_get_arr(*w, lite3cpp::HashedKey("required"));
        ASSERT_TRUE(req.has_value());
        const auto req_fields = read_str_array(parsed, *req);
        ASSERT_EQ(req_fields.size(), 2u);
        ASSERT_TRUE(contains_str(req_fields, "version"));
        ASSERT_TRUE(contains_str(req_fields, "roots"));
    };
    assert_ast_wrapper_ref("AstModule_Expr_Bool", "#/$defs/Expr_Bool");
    assert_ast_wrapper_ref("AstModule_Expr_Any", "#/$defs/Expr_Any");
    assert_ast_wrapper_ref("AstModule_Stmt_Any", "#/$defs/Stmt_Any");

    // When allow_omit_fingerprint == false, embedded wrappers require all 4 envelope fields
    {
        JsonSchemaOptions full_opts;
        full_opts.allow_omit_fingerprint = false;
        auto full_res = export_json_schema(prof, full_opts);
        ASSERT_TRUE(full_res.ok());
        const lite3cpp::Buffer full_buf = lite3cpp::lite3_json::from_json_string(full_res.value());
        const auto full_defs = full_buf.try_get_obj(0, lite3cpp::HashedKey("$defs"));
        ASSERT_TRUE(full_defs.has_value());
        const auto w = full_buf.try_get_obj(*full_defs, lite3cpp::HashedKey("AstModule_Expr_Bool"));
        ASSERT_TRUE(w.has_value());
        const auto req_fields =
            read_str_array(full_buf, *full_buf.try_get_arr(*w, lite3cpp::HashedKey("required")));
        ASSERT_EQ(req_fields.size(), 4u);
        ASSERT_TRUE(contains_str(req_fields, "version"));
        ASSERT_TRUE(contains_str(req_fields, "schema_fingerprint"));
        ASSERT_TRUE(contains_str(req_fields, "dialects"));
        ASSERT_TRUE(contains_str(req_fields, "roots"));
    }

    const auto inv_obj = parsed.try_get_obj(*props, lite3cpp::HashedKey("invariants"));
    ASSERT_TRUE(inv_obj.has_value());
    const auto inv_add = parsed.try_get_obj(*inv_obj, lite3cpp::HashedKey("additionalProperties"));
    ASSERT_TRUE(inv_add.has_value());
    ASSERT_EQ(*parsed.try_get_str(*inv_add, lite3cpp::HashedKey("$ref")), "#/$defs/AstModule_Expr_Bool");

    const auto guards_obj = parsed.try_get_obj(*props, lite3cpp::HashedKey("transition_guards"));
    ASSERT_TRUE(guards_obj.has_value());
    const auto guards_add = parsed.try_get_obj(*guards_obj, lite3cpp::HashedKey("additionalProperties"));
    ASSERT_TRUE(guards_add.has_value());
    ASSERT_EQ(*parsed.try_get_str(*guards_add, lite3cpp::HashedKey("$ref")), "#/$defs/AstModule_Expr_Bool");

    const auto method_def = parsed.try_get_obj(*defs, lite3cpp::HashedKey("ActiveMethodDef"));
    ASSERT_TRUE(method_def.has_value());
    const auto m_props = parsed.try_get_obj(*method_def, lite3cpp::HashedKey("properties"));
    ASSERT_TRUE(m_props.has_value());
    const auto m_body = parsed.try_get_obj(*m_props, lite3cpp::HashedKey("body"));
    ASSERT_TRUE(m_body.has_value());
    ASSERT_EQ(*parsed.try_get_str(*m_body, lite3cpp::HashedKey("$ref")), "#/$defs/AstModule_Stmt_Any");

    // FieldSpec wire types match ActiveType::compile_json ("any","bool","i64","f64","str","bytes","list","map")
    const auto field_spec = parsed.try_get_obj(*defs, lite3cpp::HashedKey("ActiveFieldSpec"));
    ASSERT_TRUE(field_spec.has_value());
    const auto fs_props = parsed.try_get_obj(*field_spec, lite3cpp::HashedKey("properties"));
    ASSERT_TRUE(fs_props.has_value());
    const auto fs_type = parsed.try_get_obj(*fs_props, lite3cpp::HashedKey("type"));
    ASSERT_TRUE(fs_type.has_value());
    const auto fs_enum = read_str_array(parsed, *parsed.try_get_arr(*fs_type, lite3cpp::HashedKey("enum")));
    ASSERT_EQ(fs_enum.size(), 8u);
    ASSERT_TRUE(contains_str(fs_enum, "i64"));
    ASSERT_TRUE(contains_str(fs_enum, "f64"));
    ASSERT_TRUE(contains_str(fs_enum, "str"));
    ASSERT_TRUE(contains_str(fs_enum, "bool"));
}

TEST(json_schema_custom_envelope_and_registry_cache) {
    auto schema = default_active_schema();
    auto active_type = make_sample_active_type(schema);

    int builder_calls = 0;
    SynthesisProfile custom;
    custom.name = "test.custom.env";
    custom.description = "Custom multi-rule envelope";
    custom.artifact_kind = ArtifactKind::CustomEnvelope;
    custom.schema = schema;
    custom.trust_tier = TrustTier::Governance;
    custom.custom_schema_builder = [&builder_calls](const SynthesisProfile& prof,
                                                    const JsonSchemaOptions&,
                                                    std::string_view stratified_defs_json) -> Result<std::string> {
        ++builder_calls;
        if (stratified_defs_json.empty()) {
            return Result<std::string>::failure(
                Diagnostic{Severity::Error, ErrorCode::DomainValidationFailed, "empty defs", kInvalidNode, {}});
        }
        std::string out = R"({"$schema":"https://json-schema.org/draft/2020-12/schema","title":")" +
                          prof.name + R"(","type":"object","properties":{"stmt":{"$ref":"#/$defs/Stmt_Any"}},"$defs":)" +
                          std::string(stratified_defs_json) + "}";
        return Result<std::string>::success(std::move(out));
    };
    custom.custom_envelope_codec = [](const SynthesisProfile&, std::string_view,
                                      std::span<const uint8_t>, const ActiveTypeRegistry*) {
        return CustomEnvelopeDecodeResult{};
    };

    SynthesisRegistry reg;
    ASSERT_TRUE(reg.register_profile(custom).ok());
    ASSERT_EQ(reg.schema_cache_size(), 0u);

    // Unknown profile fails
    ASSERT_FALSE(reg.export_json_schema("does.not.exist").ok());
    ASSERT_EQ(reg.schema_cache_size(), 0u);

    // First call generates & caches
    JsonSchemaOptions opts1;
    auto r1 = reg.export_json_schema("test.custom.env", opts1);
    ASSERT_TRUE(r1.ok());
    ASSERT_EQ(builder_calls, 1);
    ASSERT_EQ(reg.schema_cache_size(), 1u);

    const lite3cpp::Buffer parsed = lite3cpp::lite3_json::from_json_string(r1.value());
    const auto defs = parsed.try_get_obj(0, lite3cpp::HashedKey("$defs"));
    ASSERT_TRUE(defs.has_value());
    ASSERT_TRUE(parsed.try_get_obj(*defs, lite3cpp::HashedKey("Stmt_Any")).has_value());
    ASSERT_TRUE(parsed.try_get_obj(*defs, lite3cpp::HashedKey("Expr_Bool")).has_value());

    // Repeat call hits cache without calling builder
    auto r1_repeat = reg.export_json_schema("test.custom.env", opts1);
    ASSERT_TRUE(r1_repeat.ok());
    ASSERT_EQ(r1_repeat.value(), r1.value());
    ASSERT_EQ(builder_calls, 1);
    ASSERT_EQ(reg.schema_cache_size(), 1u);

    // Distinct option misses cache & inserts new entry
    JsonSchemaOptions opts2;
    opts2.strict_mode = false;
    auto r2 = reg.export_json_schema("test.custom.env", opts2);
    ASSERT_TRUE(r2.ok());
    ASSERT_EQ(builder_calls, 2);
    ASSERT_EQ(reg.schema_cache_size(), 2u);

    // Distinct target_active_type misses cache & inserts new entry
    JsonSchemaOptions opts3;
    opts3.target_active_type = active_type.get();
    auto r3 = reg.export_json_schema("test.custom.env", opts3);
    ASSERT_TRUE(r3.ok());
    ASSERT_EQ(builder_calls, 3);
    ASSERT_EQ(reg.schema_cache_size(), 3u);

    // clear_schema_cache empties cache
    reg.clear_schema_cache();
    ASSERT_EQ(reg.schema_cache_size(), 0u);

    // Re-populate and verify set_formal_verifier invalidates cache
    ASSERT_TRUE(reg.export_json_schema("test.custom.env", opts1).ok());
    ASSERT_EQ(reg.schema_cache_size(), 1u);
    ASSERT_EQ(builder_calls, 4);

    ASSERT_TRUE(reg.set_formal_verifier("test.custom.env", nullptr).ok());
    ASSERT_EQ(reg.schema_cache_size(), 0u);

    // Bounded cache eviction past kMaxSchemaCacheEntries (128)
    for (size_t i = 0; i < SynthesisRegistry::kMaxSchemaCacheEntries + 12; ++i) {
        SynthesisProfile p = custom;
        p.name = "evict.profile." + std::to_string(i);
        ASSERT_TRUE(reg.register_profile(p).ok());
        ASSERT_TRUE(reg.export_json_schema(p.name, opts1).ok());
        ASSERT_TRUE(reg.schema_cache_size() <= SynthesisRegistry::kMaxSchemaCacheEntries);
    }
    ASSERT_EQ(reg.schema_cache_size(), SynthesisRegistry::kMaxSchemaCacheEntries);
}

TEST(json_schema_children_modes_allowed_values_and_custom_types) {
    SchemaRegistry sreg;
    auto d = sreg.dialect("demo", 1);
    const TypeId tok_ty = d.opaque_type("demo.Token");
    d.op("demo.make_token", NodeCategory::Expr)
        .attr("mode", kTypeString, true, std::nullopt,
              {Value::from_string("fast"), Value::from_string("safe")})
        .attr("level", kTypeInt64, false, std::nullopt,
              {Value::from_i64(1), Value::from_i64(2)})
        .returns(tok_ty)
        .description("Build a demo token");
    d.op("demo.check_token", NodeCategory::Expr)
        .child("tok", NodeCategory::Expr, tok_ty)
        .returns(kTypeBool);
    d.op("demo.all", NodeCategory::Expr)
        .variadic_children(1, 16, NodeCategory::Expr, kTypeBool)
        .returns(kTypeBool);

    auto sres = sreg.freeze();
    ASSERT_TRUE(sres.ok());
    const auto schema = sres.value();

    SynthesisProfile prof;
    prof.name = "demo.custom_types.v1";
    prof.schema = schema;
    prof.allowed_root_categories = {NodeCategory::Expr};
    prof.expected_root_type = kTypeBool;

    auto res = export_json_schema(prof, JsonSchemaOptions{});
    ASSERT_TRUE(res.ok());

    const lite3cpp::Buffer parsed = lite3cpp::lite3_json::from_json_string(res.value());
    const auto defs = parsed.try_get_obj(0, lite3cpp::HashedKey("$defs"));
    ASSERT_TRUE(defs.has_value());

    // Custom type bucket exists and references demo.make_token
    const auto tok_bucket = parsed.try_get_obj(*defs, lite3cpp::HashedKey("Expr_demo_Token"));
    ASSERT_TRUE(tok_bucket.has_value());
    const auto tok_refs = read_ref_array(parsed, *parsed.try_get_arr(*tok_bucket, lite3cpp::HashedKey("anyOf")));
    ASSERT_EQ(tok_refs.size(), 1u);
    ASSERT_EQ(tok_refs[0], "#/$defs/op_demo_make_token");

    // AttrSpec::allowed_values emitted as JSON Schema "enum"
    const auto make_op = parsed.try_get_obj(*defs, lite3cpp::HashedKey("op_demo_make_token"));
    ASSERT_TRUE(make_op.has_value());
    ASSERT_EQ(*parsed.try_get_str(*make_op, lite3cpp::HashedKey("description")), "Build a demo token");
    const auto make_props = parsed.try_get_obj(*make_op, lite3cpp::HashedKey("properties"));
    const auto make_attrs = parsed.try_get_obj(*make_props, lite3cpp::HashedKey("attrs"));
    const auto attr_props = parsed.try_get_obj(*make_attrs, lite3cpp::HashedKey("properties"));
    const auto mode_attr = parsed.try_get_obj(*attr_props, lite3cpp::HashedKey("mode"));
    const auto mode_enum = read_str_array(parsed, *parsed.try_get_arr(*mode_attr, lite3cpp::HashedKey("enum")));
    ASSERT_EQ(mode_enum.size(), 2u);
    ASSERT_EQ(mode_enum[0], "fast");
    ASSERT_EQ(mode_enum[1], "safe");

    const auto level_attr = parsed.try_get_obj(*attr_props, lite3cpp::HashedKey("level"));
    const auto level_enum_arr = parsed.try_get_arr(*level_attr, lite3cpp::HashedKey("enum"));
    ASSERT_TRUE(level_enum_arr.has_value());
    ASSERT_EQ(*parsed.arr_try_get_i64(*level_enum_arr, 0), 1);
    ASSERT_EQ(*parsed.arr_try_get_i64(*level_enum_arr, 1), 2);

    // Fixed slot references custom bucket
    const auto check_op = parsed.try_get_obj(*defs, lite3cpp::HashedKey("op_demo_check_token"));
    const auto check_props = parsed.try_get_obj(*check_op, lite3cpp::HashedKey("properties"));
    const auto check_children = parsed.try_get_obj(*check_props, lite3cpp::HashedKey("children"));
    ASSERT_EQ(*parsed.try_get_str(*check_children, lite3cpp::HashedKey("type")), "object");
    const auto slot_props = parsed.try_get_obj(*check_children, lite3cpp::HashedKey("properties"));
    const auto tok_slot = parsed.try_get_obj(*slot_props, lite3cpp::HashedKey("tok"));
    ASSERT_EQ(*parsed.try_get_str(*tok_slot, lite3cpp::HashedKey("$ref")), "#/$defs/Expr_demo_Token");

    // Variadic children emits array with minItems/maxItems/items.$ref
    const auto all_op = parsed.try_get_obj(*defs, lite3cpp::HashedKey("op_demo_all"));
    const auto all_props = parsed.try_get_obj(*all_op, lite3cpp::HashedKey("properties"));
    const auto all_children = parsed.try_get_obj(*all_props, lite3cpp::HashedKey("children"));
    ASSERT_EQ(*parsed.try_get_str(*all_children, lite3cpp::HashedKey("type")), "array");
    ASSERT_EQ(*parsed.try_get_i64(*all_children, lite3cpp::HashedKey("minItems")), 1);
    ASSERT_EQ(*parsed.try_get_i64(*all_children, lite3cpp::HashedKey("maxItems")), 16);
    const auto all_items = parsed.try_get_obj(*all_children, lite3cpp::HashedKey("items"));
    ASSERT_EQ(*parsed.try_get_str(*all_items, lite3cpp::HashedKey("$ref")), "#/$defs/Expr_Bool");
}

TEST(json_schema_empty_bucket_fallback_and_error_paths) {
    auto schema = default_active_schema();

    // Referenced bucket with 0 matching ops emits {"not":{}} instead of empty anyOf/oneOf
    {
        SynthesisProfile expr_only_at;
        expr_only_at.name = "test.expr_only_active_type";
        expr_only_at.artifact_kind = ArtifactKind::ActiveTypeSpec;
        expr_only_at.schema = schema;
        expr_only_at.allowed_ops = {"core.literal.bool"};

        auto res = export_json_schema(expr_only_at, JsonSchemaOptions{});
        ASSERT_TRUE(res.ok());
        const lite3cpp::Buffer parsed = lite3cpp::lite3_json::from_json_string(res.value());
        const auto defs = parsed.try_get_obj(0, lite3cpp::HashedKey("$defs"));
        ASSERT_TRUE(defs.has_value());

        const auto stmt_any = parsed.try_get_obj(*defs, lite3cpp::HashedKey("Stmt_Any"));
        ASSERT_TRUE(stmt_any.has_value());
        ASSERT_TRUE(parsed.try_get_obj(*stmt_any, lite3cpp::HashedKey("not")).has_value());
        ASSERT_FALSE(parsed.try_get_arr(*stmt_any, lite3cpp::HashedKey("anyOf")).has_value());
        ASSERT_FALSE(parsed.try_get_arr(*stmt_any, lite3cpp::HashedKey("oneOf")).has_value());
    }

    // Error paths: null schema
    {
        SynthesisProfile null_prof;
        null_prof.name = "bad.null";
        ASSERT_TRUE(effective_ops(null_prof).empty());
        ASSERT_FALSE(export_json_schema(null_prof).ok());
    }

    // Error paths: min_roots == 0 and min_roots > max_roots
    {
        SynthesisProfile p;
        p.name = "bad.roots.zero";
        p.schema = schema;
        p.min_roots = 0;
        p.max_roots = 1;
        ASSERT_FALSE(export_json_schema(p).ok());

        p.min_roots = 3;
        p.max_roots = 2;
        ASSERT_FALSE(export_json_schema(p).ok());
    }

    // Error path: CustomEnvelope without custom_schema_builder
    {
        SynthesisProfile p;
        p.name = "bad.custom.missing_builder";
        p.artifact_kind = ArtifactKind::CustomEnvelope;
        p.schema = schema;
        ASSERT_FALSE(export_json_schema(p).ok());
    }
}

TEST(repair_rank_candidates_edit_distance_and_edge_cases) {
    // 1. "core.cmp.equals" ranks "core.cmp.eq" #1
    {
        const std::vector<std::string_view> vocab = {
            "core.cmp.neq",
            "core.cmp.lt",
            "core.cmp.lte",
            "core.cmp.gt",
            "core.cmp.gte",
            "core.cmp.eq",
            "core.cmp.in",
            "core.cmp.prefix",
            "core.cmp.between",
            "core.logic.all_of",
            "lite3.lens.get",
        };
        const auto ranked = rank_candidates("core.cmp.equals", vocab, 5);
        ASSERT_EQ(ranked.size(), 5u);
        ASSERT_EQ(ranked[0], "core.cmp.eq");
    }

    // 2. "core.logc.and" ranks "core.logic.and" #1
    {
        const std::vector<std::string_view> vocab = {
            "core.logic.all_of",
            "core.logic.any_of",
            "core.logic.not",
            "core.logic.ite",
            "core.logic.and",
            "core.logic.or",
            "core.cmp.eq",
        };
        const auto ranked = rank_candidates("core.logc.and", vocab, 5);
        ASSERT_EQ(ranked.size(), 5u);
        ASSERT_EQ(ranked[0], "core.logic.and");
    }

    // 3. Case-insensitive matching & deterministic lexicographic tie-breaking
    {
        const std::vector<std::string_view> vocab = {
            "core.cmp.neq",
            "core.cmp.eq",
            "core.cmp.lt",
        };
        const auto ranked = rank_candidates("CORE.CMP.EQ", vocab, 3);
        ASSERT_EQ(ranked.size(), 3u);
        ASSERT_EQ(ranked[0], "core.cmp.eq");
    }

    // 4. Deduplicates identical entries, skips empty strings, caps at max_k
    {
        const std::vector<std::string_view> vocab = {
            "",
            "alpha",
            "alpha",
            "",
            "alpb",
            "gamma",
            "delta",
            "alpha",
        };
        const auto ranked = rank_candidates("alph", vocab, 2);
        ASSERT_EQ(ranked.size(), 2u);
        ASSERT_EQ(ranked[0], "alpha");
        ASSERT_EQ(ranked[1], "alpb");

        const auto all_unique = rank_candidates("alph", vocab, 10);
        ASSERT_EQ(all_unique.size(), 4u);
    }

    // 5. Empty vocabulary and max_k == 0 return empty cleanly
    {
        const std::vector<std::string_view> empty_vocab;
        ASSERT_TRUE(rank_candidates("anything", empty_vocab, 5).empty());

        const std::vector<std::string_view> non_empty = {"core.cmp.eq", "core.cmp.lt"};
        ASSERT_TRUE(rank_candidates("core.cmp.eq", non_empty, 0).empty());

        const std::vector<std::string_view> only_empty = {"", ""};
        ASSERT_TRUE(rank_candidates("core.cmp.eq", only_empty, 5).empty());
    }

    // 6. Long strings handled cleanly without quadratic blowup
    {
        const std::string long_prefix(4000, 'a');
        const std::string long_query = long_prefix + "tail_x";
        const std::string long_exact = long_prefix + "tail_x";
        const std::string long_near = long_prefix + "tail_y";
        const std::string long_far(4000, 'z');
        const std::vector<std::string_view> vocab = {long_far, long_near, long_exact};
        const auto ranked = rank_candidates(long_query, vocab, 3);
        ASSERT_EQ(ranked.size(), 3u);
        ASSERT_EQ(ranked[0], long_exact);
        ASSERT_EQ(ranked[1], long_near);
        ASSERT_EQ(ranked[2], long_far);
    }

    // 7. Needle > 512 bytes whose first 512 bytes match a haystack must NOT falsely receive substring bonus
    {
        const std::string query = std::string(512, 'a') + "B";
        // Same ci_dist = 1, but all-uppercase first 512 chars + wrong tail (exact_dist = 128).
        // If find_ci_ascii clamped needle.size() to 512, cand_false would falsely get -3 substring bonus.
        const std::string cand_false = std::string(512, 'A') + "X";
        // Same ci_dist = 1, exact case match everywhere except byte 0 (exact_dist = 1).
        const std::string cand_case_match = "x" + std::string(511, 'a') + "B";
        const std::vector<std::string_view> vocab = {cand_false, cand_case_match};
        const auto ranked = rank_candidates(query, vocab, 2);
        ASSERT_EQ(ranked.size(), 2u);
        ASSERT_EQ(ranked[0], cand_case_match);
        ASSERT_EQ(ranked[1], cand_false);
    }
}

TEST(repair_enrich_diagnostics_unknown_op_and_path_normalization) {
    auto schema = default_active_schema();
    SynthesisProfile pred = make_predicate_profile(schema);

    // UnknownOp with JSON Pointer path "/roots/0" -> normalized to "$.roots[0]"
    {
        std::vector<Diagnostic> diags = {
            Diagnostic{Severity::Error, ErrorCode::UnknownOp, "Unknown op 'core.cmp.equals'",
                       kInvalidNode, SourceSpan{0, 0, "/roots/0"}},
            Diagnostic{Severity::Error, ErrorCode::WireDecodeError, "Unknown op 'lite3.lens.set'",
                       kInvalidNode, SourceSpan{0, 0, "roots[0]"}},
            Diagnostic{Severity::Error, ErrorCode::UnknownOp, "Unknown op 'core.cmp.equals'",
                       kInvalidNode, SourceSpan{0, 0, ""}},
            Diagnostic{Severity::Error, ErrorCode::UnknownOp, "Unknown op 'core.cmp.equals'",
                       kInvalidNode, SourceSpan{0, 0, "$.roots[0]"}},
            Diagnostic{Severity::Error, ErrorCode::UnknownOp, "Unknown op 'core.cmp.equals'",
                       kInvalidNode, SourceSpan{0, 0, "[0].op"}},
        };

        const auto repaired = enrich_diagnostics(SynthStage::Decode, diags, pred);
        ASSERT_EQ(repaired.size(), 5u);

        // First diagnostic: UnknownOp
        ASSERT_EQ(repaired[0].stage, SynthStage::Decode);
        ASSERT_EQ(repaired[0].error_code, ErrorCode::UnknownOp);
        ASSERT_EQ(repaired[0].code, "UnknownOp");
        ASSERT_EQ(repaired[0].json_path, "$.roots[0]");
        ASSERT_EQ(repaired[0].actual, "core.cmp.equals");
        ASSERT_FALSE(repaired[0].candidates.empty());
        ASSERT_TRUE(repaired[0].candidates.size() <= 5u);
        ASSERT_EQ(repaired[0].candidates[0], "core.cmp.eq");
        ASSERT_FALSE(contains_str(repaired[0].candidates, "lite3.lens.set"));
        ASSERT_FALSE(contains_str(repaired[0].candidates, "core.control.for_each"));

        // Second diagnostic: WireDecodeError with "Unknown op 'lite3.lens.set'" (a DENIED op!)
        // Must NEVER suggest denied ops even when exact match is denied.
        ASSERT_EQ(repaired[1].error_code, ErrorCode::WireDecodeError);
        ASSERT_EQ(repaired[1].code, "WireDecodeError");
        ASSERT_EQ(repaired[1].json_path, "$.roots[0]");
        ASSERT_EQ(repaired[1].actual, "lite3.lens.set");
        ASSERT_FALSE(repaired[1].candidates.empty());
        ASSERT_FALSE(contains_str(repaired[1].candidates, "lite3.lens.set"));
        ASSERT_FALSE(contains_str(repaired[1].candidates, "core.control.for_each"));
        ASSERT_FALSE(contains_str(repaired[1].candidates, "lite3.active.prop"));
        ASSERT_EQ(repaired[1].candidates[0], "lite3.lens.get");

        // Path normalization edge cases
        ASSERT_EQ(repaired[2].json_path, "$");
        ASSERT_EQ(repaired[3].json_path, "$.roots[0]");
        ASSERT_EQ(repaired[4].json_path, "$[0].op");
    }

    // ProfilePolicy disallowed-op diagnostics ("Disallowed op '...'" and generic "Op '...'")
    {
        std::vector<Diagnostic> diags = {
            Diagnostic{Severity::Error, ErrorCode::UnknownOp,
                       "Disallowed op 'lite3.lens.set' in profile 'test.predicate.v1'",
                       0, SourceSpan{0, 0, "/roots/0"}},
            Diagnostic{Severity::Error, ErrorCode::DomainValidationFailed,
                       "Disallowed op 'lite3.lens.set' violates PureReadOnly tier",
                       0, SourceSpan{0, 0, "/roots/0"}},
            Diagnostic{Severity::Error, ErrorCode::UnknownOp,
                       "Op 'lite3.lens.set' is forbidden by profile policy",
                       0, SourceSpan{0, 0, "/roots/0"}},
        };
        const auto repaired = enrich_diagnostics(SynthStage::ProfilePolicy, diags, pred);
        ASSERT_EQ(repaired.size(), 3u);
        for (const RepairDiagnostic& rd : repaired) {
            ASSERT_EQ(rd.stage, SynthStage::ProfilePolicy);
            ASSERT_EQ(rd.actual, "lite3.lens.set");
            ASSERT_FALSE(rd.candidates.empty());
            ASSERT_EQ(rd.candidates[0], "lite3.lens.get");
            ASSERT_FALSE(contains_str(rd.candidates, "lite3.lens.set"));
        }
    }
}

TEST(repair_enrich_diagnostics_attrs_enums_slots_types_and_domain) {
    // Build a custom schema with an op that has multiple attrs and allowed_values
    SchemaRegistry sreg;
    register_all_core_dialects(sreg);
    register_lite3_lens_dialect(sreg);
    register_lite3_active_dialect(sreg);
    {
        auto d = sreg.dialect("demo", 1);
        d.op("demo.choose", NodeCategory::Expr)
            .attr("mode", kTypeString, true, std::nullopt,
                  {Value::from_string("fast"), Value::from_string("safe"), Value::from_string("strict")})
            .attr("level", kTypeInt64, false, std::nullopt,
                  {Value::from_i64(1), Value::from_i64(2), Value::from_i64(3)})
            .returns(kTypeBool);
    }
    auto sres = sreg.freeze();
    ASSERT_TRUE(sres.ok());
    const auto schema = sres.value();

    SynthesisProfile pred = make_predicate_profile(schema);
    pred.allowed_ops.push_back("demo.choose");

    // 1. UnknownAttr & MissingRequiredAttr & AttrTypeMismatch
    {
        std::vector<Diagnostic> diags = {
            Diagnostic{Severity::Error, ErrorCode::UnknownAttr,
                       "Unknown attribute 'mod' on op 'demo.choose'",
                       0, SourceSpan{0, 0, "/roots/0"}},
            Diagnostic{Severity::Error, ErrorCode::MissingRequiredAttr,
                       "Missing required attribute 'mode' on op 'demo.choose'",
                       0, SourceSpan{0, 0, "/roots/0"}},
            Diagnostic{Severity::Error, ErrorCode::AttrTypeMismatch,
                       "Attribute 'level' on op 'demo.choose' has incompatible type",
                       0, SourceSpan{0, 0, "/roots/0"}},
        };
        const auto repaired = enrich_diagnostics(SynthStage::Validate, diags, pred);
        ASSERT_EQ(repaired.size(), 3u);

        // UnknownAttr
        ASSERT_EQ(repaired[0].code, "UnknownAttr");
        ASSERT_EQ(repaired[0].actual, "mod");
        ASSERT_EQ(repaired[0].candidates.size(), 2u);
        ASSERT_EQ(repaired[0].candidates[0], "mode");
        ASSERT_EQ(repaired[0].candidates[1], "level");

        // MissingRequiredAttr
        ASSERT_EQ(repaired[1].code, "MissingRequiredAttr");
        ASSERT_EQ(repaired[1].expected, "mode");
        ASSERT_EQ(repaired[1].candidates.size(), 2u);
        ASSERT_TRUE(contains_str(repaired[1].candidates, "mode"));
        ASSERT_TRUE(contains_str(repaired[1].candidates, "level"));

        // AttrTypeMismatch
        ASSERT_EQ(repaired[2].code, "AttrTypeMismatch");
        ASSERT_EQ(repaired[2].expected, "int64");
    }

    // 2. EnumConstraintViolation -> populates allowed_values in candidates
    {
        std::vector<Diagnostic> diags = {
            Diagnostic{Severity::Error, ErrorCode::EnumConstraintViolation,
                       "Attribute 'mode' on op 'demo.choose' violates allowed enum values",
                       0, SourceSpan{0, 0, "/roots/0"}},
            Diagnostic{Severity::Error, ErrorCode::EnumConstraintViolation,
                       "Attribute 'level' on op 'demo.choose' violates allowed enum values",
                       0, SourceSpan{0, 0, "/roots/0"}},
        };
        const auto repaired = enrich_diagnostics(SynthStage::Validate, diags, pred);
        ASSERT_EQ(repaired.size(), 2u);

        ASSERT_EQ(repaired[0].code, "EnumConstraintViolation");
        ASSERT_EQ(repaired[0].candidates.size(), 3u);
        ASSERT_EQ(repaired[0].candidates[0], "fast");
        ASSERT_EQ(repaired[0].candidates[1], "safe");
        ASSERT_EQ(repaired[0].candidates[2], "strict");

        ASSERT_EQ(repaired[1].candidates.size(), 3u);
        ASSERT_EQ(repaired[1].candidates[0], "1");
        ASSERT_EQ(repaired[1].candidates[1], "2");
        ASSERT_EQ(repaired[1].candidates[2], "3");
    }

    // 3. WireDecodeError "Unknown child slot 'left' on op 'core.cmp.eq'" -> ["lhs", "rhs"]
    {
        std::vector<Diagnostic> diags = {
            Diagnostic{Severity::Error, ErrorCode::WireDecodeError,
                       "Unknown child slot 'left' on op 'core.cmp.eq'",
                       kInvalidNode, SourceSpan{0, 0, "/roots/0/children/left"}},
        };
        const auto repaired = enrich_diagnostics(SynthStage::Decode, diags, pred);
        ASSERT_EQ(repaired.size(), 1u);
        ASSERT_EQ(repaired[0].code, "WireDecodeError");
        ASSERT_EQ(repaired[0].json_path, "$.roots[0].children.left");
        ASSERT_EQ(repaired[0].actual, "left");
        ASSERT_EQ(repaired[0].candidates.size(), 2u);
        ASSERT_EQ(repaired[0].candidates[0], "lhs");
        ASSERT_EQ(repaired[0].candidates[1], "rhs");
    }

    // 4. TypeMismatch -> extracts expected/actual & suggests profile-allowed ops matching expected type (never denied!)
    {
        // Restrict allowed ops so we can also verify denied ops are never suggested
        SynthesisProfile tight = pred;
        tight.denied_ops.push_back("core.literal.bool");
        tight.denied_ops.push_back("lite3.lens.set");

        std::vector<Diagnostic> diags = {
            Diagnostic{Severity::Error, ErrorCode::TypeMismatch,
                       "Type mismatch for child 0 of op 'core.logic.not': expected bool, got int64",
                       1, SourceSpan{0, 0, "/roots/0/children/operand"}},
        };
        const auto repaired = enrich_diagnostics(SynthStage::Validate, diags, tight);
        ASSERT_EQ(repaired.size(), 1u);
        ASSERT_EQ(repaired[0].code, "TypeMismatch");
        ASSERT_EQ(repaired[0].json_path, "$.roots[0].children.operand");
        ASSERT_EQ(repaired[0].expected, "bool");
        ASSERT_EQ(repaired[0].actual, "int64");
        ASSERT_FALSE(repaired[0].candidates.empty());
        ASSERT_TRUE(repaired[0].candidates.size() <= 5u);
        ASSERT_FALSE(contains_str(repaired[0].candidates, "core.literal.bool"));
        ASSERT_FALSE(contains_str(repaired[0].candidates, "lite3.lens.set"));
        for (const std::string& cand : repaired[0].candidates) {
            const auto oid = schema->find_op(cand);
            ASSERT_TRUE(oid.has_value());
            const OpDef& odef = schema->op_def(*oid);
            ASSERT_EQ(odef.category, NodeCategory::Expr);
            ASSERT_TRUE(odef.return_type == kTypeBool || odef.return_type == kTypeAny);
        }
    }

    // 5. CategoryMismatch -> extracts expected category from parent op slot & suggests matching allowed ops
    {
        std::vector<Diagnostic> diags = {
            Diagnostic{Severity::Error, ErrorCode::CategoryMismatch,
                       "Child 0 of op 'core.logic.not' has mismatched category",
                       1, SourceSpan{0, 0, "/roots/0/children/operand"}},
        };
        const auto repaired = enrich_diagnostics(SynthStage::Validate, diags, pred);
        ASSERT_EQ(repaired.size(), 1u);
        ASSERT_EQ(repaired[0].code, "CategoryMismatch");
        ASSERT_EQ(repaired[0].expected, "expr");
        ASSERT_EQ(repaired[0].actual, "stmt");
        ASSERT_FALSE(repaired[0].candidates.empty());
        ASSERT_TRUE(repaired[0].candidates.size() <= 5u);
        for (const std::string& cand : repaired[0].candidates) {
            const auto oid = schema->find_op(cand);
            ASSERT_TRUE(oid.has_value());
            ASSERT_EQ(schema->op_def(*oid).category, NodeCategory::Expr);
        }
    }

    // 6. ArityMismatch on fixed and variadic ops
    {
        std::vector<Diagnostic> diags = {
            Diagnostic{Severity::Error, ErrorCode::ArityMismatch,
                       "Op 'core.cmp.eq' expects between 2 and 2 children, got 1",
                       0, SourceSpan{0, 0, "/roots/0"}},
            Diagnostic{Severity::Error, ErrorCode::ArityMismatch,
                       "Variadic op 'core.logic.all_of' expects between 1 and 65535 children, got 0",
                       0, SourceSpan{0, 0, "/roots/0"}},
        };
        const auto repaired = enrich_diagnostics(SynthStage::Validate, diags, pred);
        ASSERT_EQ(repaired.size(), 2u);

        // Fixed op: expected == "2", actual == "1", candidates == ["lhs", "rhs"] in declaration order
        ASSERT_EQ(repaired[0].code, "ArityMismatch");
        ASSERT_EQ(repaired[0].expected, "2");
        ASSERT_EQ(repaired[0].actual, "1");
        ASSERT_EQ(repaired[0].candidates.size(), 2u);
        ASSERT_EQ(repaired[0].candidates[0], "lhs");
        ASSERT_EQ(repaired[0].candidates[1], "rhs");

        // Variadic op: expected == "1..65535", actual == "0", no named slots
        ASSERT_EQ(repaired[1].code, "ArityMismatch");
        ASSERT_EQ(repaired[1].expected, "1..65535");
        ASSERT_EQ(repaired[1].actual, "0");
        ASSERT_TRUE(repaired[1].candidates.empty());
    }

    // 7. DomainValidationFailed with target_active_type ranks properties and fields,
    //    and does not corrupt quoted keywords like "Attribute 'path' on op 'lite3.lens.get'..."
    {
        auto active_schema = default_active_schema();
        auto active_type = make_sample_active_type(active_schema, true);
        SynthesisProfile at_pred = make_predicate_profile(active_schema);

        std::vector<Diagnostic> diags = {
            Diagnostic{Severity::Error, ErrorCode::DomainValidationFailed,
                       "Unknown or empty active property 'is_hgh'",
                       0, SourceSpan{0, 0, "/roots/0"}},
            Diagnostic{Severity::Error, ErrorCode::DomainValidationFailed,
                       "Op 'lite3.lens.get' references unknown field 'amnt'",
                       0, SourceSpan{0, 0, "/roots/0"}},
            Diagnostic{Severity::Error, ErrorCode::DomainValidationFailed,
                       "Attribute 'path' on op 'lite3.lens.get' must not be empty",
                       0, SourceSpan{0, 0, "/roots/0"}},
        };
        const auto repaired =
            enrich_diagnostics(SynthStage::Validate, diags, at_pred, active_type.get());
        ASSERT_EQ(repaired.size(), 3u);
        ASSERT_EQ(repaired[0].code, "DomainValidationFailed");
        ASSERT_EQ(repaired[0].actual, "is_hgh");
        ASSERT_FALSE(repaired[0].candidates.empty());
        ASSERT_EQ(repaired[0].candidates[0], "is_high");

        ASSERT_EQ(repaired[1].actual, "amnt");
        ASSERT_FALSE(repaired[1].candidates.empty());
        ASSERT_EQ(repaired[1].candidates[0], "amount");

        // Quoted 'path' must NOT corrupt actual into " on op " or grab "lite3.lens.get"
        ASSERT_TRUE(repaired[2].actual.empty());
        ASSERT_TRUE(repaired[2].candidates.empty());
    }
}

TEST(repair_diagnostics_to_json_escaping_and_roundtrip) {
    // Empty vector produces valid empty JSON array
    {
        const std::string empty_json = repair_diagnostics_to_json({});
        ASSERT_EQ(empty_json, "[]");
        const lite3cpp::Buffer parsed = lite3cpp::lite3_json::from_json_string(empty_json);
        ASSERT_EQ(parsed.view().arr_size(0), 0u);
    }

    // Special characters: quotes, backslashes, newlines, tabs, control chars
    RepairDiagnostic d1;
    d1.stage = SynthStage::Validate;
    d1.error_code = ErrorCode::UnknownOp;
    d1.code = "UnknownOp";
    d1.json_path = "$.roots[0]";
    d1.message = "Bad \"op\" \\ path\nline2\r\tctrl:\x01\x1f";
    d1.expected = "allowed op";
    d1.actual = "core.cmp.\"eq\"";
    d1.candidates = {"core.cmp.eq", "core.cmp.neq"};
    d1.witness_json = "";

    RepairDiagnostic d2;
    d2.stage = SynthStage::FormalProof;
    d2.error_code = ErrorCode::DomainValidationFailed;
    d2.code = "DomainValidationFailed";
    d2.json_path = "$";
    d2.message = "Counterexample found";
    d2.witness_json = R"({"amount":-5,"status":"draft"})";

    const std::string json = repair_diagnostics_to_json({d1, d2});
    const lite3cpp::Buffer parsed = lite3cpp::lite3_json::from_json_string(json);
    ASSERT_EQ(parsed.view().arr_size(0), 2u);

    const auto obj0 = parsed.arr_try_get_obj(0, 0);
    ASSERT_TRUE(obj0.has_value());
    ASSERT_EQ(*parsed.try_get_str(*obj0, lite3cpp::HashedKey("stage")), "Validate");
    ASSERT_EQ(*parsed.try_get_str(*obj0, lite3cpp::HashedKey("code")), "UnknownOp");
    ASSERT_EQ(*parsed.try_get_str(*obj0, lite3cpp::HashedKey("json_path")), "$.roots[0]");
    ASSERT_EQ(*parsed.try_get_str(*obj0, lite3cpp::HashedKey("message")), d1.message);
    ASSERT_EQ(*parsed.try_get_str(*obj0, lite3cpp::HashedKey("expected")), "allowed op");
    ASSERT_EQ(*parsed.try_get_str(*obj0, lite3cpp::HashedKey("actual")), d1.actual);
    ASSERT_EQ(*parsed.try_get_str(*obj0, lite3cpp::HashedKey("witness_json")), "");

    const auto cand_arr = parsed.try_get_arr(*obj0, lite3cpp::HashedKey("candidates"));
    ASSERT_TRUE(cand_arr.has_value());
    const auto cands = read_str_array(parsed, *cand_arr);
    ASSERT_EQ(cands.size(), 2u);
    ASSERT_EQ(cands[0], "core.cmp.eq");
    ASSERT_EQ(cands[1], "core.cmp.neq");

    const auto obj1 = parsed.arr_try_get_obj(0, 1);
    ASSERT_TRUE(obj1.has_value());
    ASSERT_EQ(*parsed.try_get_str(*obj1, lite3cpp::HashedKey("stage")), "FormalProof");
    ASSERT_EQ(*parsed.try_get_str(*obj1, lite3cpp::HashedKey("code")), "DomainValidationFailed");
    ASSERT_EQ(*parsed.try_get_str(*obj1, lite3cpp::HashedKey("witness_json")), d2.witness_json);
}

TEST(repair_end_to_end_codec_and_validator_diagnostics) {
    auto schema = default_active_schema();
    SynthesisProfile pred = make_predicate_profile(schema);
    DecodeOptions dopts;
    dopts.verify_fingerprint = false;
    dopts.validate_on_decode = true;

    // 1. Real decode_json UnknownOp
    {
        const std::string bad_op_json = R"({
            "version": 1,
            "roots": [{"op": "core.cmp.equals"}]
        })";
        auto r = decode_json(bad_op_json, *schema, dopts);
        ASSERT_FALSE(r.ok());
        const auto repaired = enrich_diagnostics(SynthStage::Decode, r.diagnostics(), pred);
        ASSERT_EQ(repaired.size(), 1u);
        ASSERT_EQ(repaired[0].code, "UnknownOp");
        ASSERT_EQ(repaired[0].json_path, "$.roots[0]");
        ASSERT_EQ(repaired[0].actual, "core.cmp.equals");
        ASSERT_FALSE(repaired[0].candidates.empty());
        ASSERT_EQ(repaired[0].candidates[0], "core.cmp.eq");
        ASSERT_FALSE(contains_str(repaired[0].candidates, "lite3.lens.set"));
    }

    // 2. Real decode_json unknown child slot on core.cmp.eq
    {
        const std::string bad_slot_json = R"({
            "version": 1,
            "roots": [{
                "op": "core.cmp.eq",
                "children": {
                    "left": {"op": "core.literal.i64", "attrs": {"value": 1}},
                    "rhs": {"op": "core.literal.i64", "attrs": {"value": 2}}
                }
            }]
        })";
        auto r = decode_json(bad_slot_json, *schema, dopts);
        ASSERT_FALSE(r.ok());
        const auto repaired = enrich_diagnostics(SynthStage::Decode, r.diagnostics(), pred);
        ASSERT_FALSE(repaired.empty());
        ASSERT_EQ(repaired[0].code, "WireDecodeError");
        ASSERT_EQ(repaired[0].json_path, "$.roots[0].children.left");
        ASSERT_EQ(repaired[0].actual, "left");
        ASSERT_EQ(repaired[0].candidates.size(), 2u);
        ASSERT_EQ(repaired[0].candidates[0], "lhs");
        ASSERT_EQ(repaired[0].candidates[1], "rhs");
    }

    // 3. Real Validator TypeMismatch (core.logic.not given core.literal.i64)
    {
        const std::string bad_type_json = R"({
            "version": 1,
            "roots": [{
                "op": "core.logic.not",
                "children": {
                    "operand": {"op": "core.literal.i64", "attrs": {"value": 42}}
                }
            }]
        })";
        auto r = decode_json(bad_type_json, *schema, dopts);
        ASSERT_FALSE(r.ok());
        const auto repaired = enrich_diagnostics(SynthStage::Validate, r.diagnostics(), pred);
        ASSERT_EQ(repaired.size(), 1u);
        ASSERT_EQ(repaired[0].code, "TypeMismatch");
        ASSERT_EQ(repaired[0].json_path, "$.roots[0].children.operand");
        ASSERT_EQ(repaired[0].expected, "bool");
        ASSERT_EQ(repaired[0].actual, "int64");
        ASSERT_FALSE(repaired[0].candidates.empty());
        ASSERT_FALSE(contains_str(repaired[0].candidates, "lite3.lens.set"));

        // Verify repair_diagnostics_to_json serializes cleanly
        const std::string json = repair_diagnostics_to_json(repaired);
        const lite3cpp::Buffer parsed = lite3cpp::lite3_json::from_json_string(json);
        ASSERT_EQ(parsed.view().arr_size(0), 1u);
    }
}
