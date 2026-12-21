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

// ============================================================================
// Task 4 Tests: ExecutableBundle v1, Trust Lifecycle, Pipeline & Built-In Profiles
// ============================================================================

TEST(pipeline_builtin_predicate_end_to_end) {
    SynthesisRegistry reg;
    register_builtin_profiles(reg);
    ASSERT_TRUE(reg.find("dendron.predicate.v1") != nullptr);
    ASSERT_TRUE(reg.find("dendron.lens.v1") != nullptr);
    ASSERT_TRUE(reg.find("dendron.active_type.v1") != nullptr);

    // Idempotent second call
    register_builtin_profiles(reg);
    ASSERT_EQ(reg.size(), 3u);

    SynthesisPipeline pipeline(reg);
    HmacSha256Sealer sealer("key-pred-1", "predicate-secret-key-0123456789");
    auto schema = default_active_schema();
    auto invoice_type = make_sample_active_type(schema, true);

    // 1. Omitting version/schema_fingerprint/dialects + ctx_get + lite3.active.prop
    {
        const std::string pred_json = R"({
            "roots": [{
                "op": "core.logic.all_of",
                "children": [
                    {"op": "lite3.active.prop", "attrs": {"name": "is_high"}},
                    {
                        "op": "core.cmp.eq",
                        "children": {
                            "lhs": {"op": "lite3.lens.get", "attrs": {"path": "status"}},
                            "rhs": {"op": "lite3.lens.ctx_get", "attrs": {"path": "want_status"}}
                        }
                    }
                ]
            }]
        })";

        SynthesisRequest req;
        req.profile_name = "dendron.predicate.v1";
        req.payload_json = pred_json;
        req.author_id = "llm-agent-1";
        req.target_active_type = invoice_type.get();
        req.test_vectors = {
            TestVector{"high_paid", R"({"amount":250,"status":"paid"})", "",
                       R"({"want_status":"paid"})", "", "", "true", true},
            TestVector{"low_paid", R"({"amount":50,"status":"paid"})", "",
                       R"({"want_status":"paid"})", "", "", "false", true},
            TestVector{"high_draft", R"({"amount":250,"status":"draft"})", "",
                       R"({"want_status":"paid"})", "", "", "false", true},
        };

        const SynthesisResult res = pipeline.verify_and_package(req, sealer, 1700000001000LL);
        ASSERT_TRUE(res.ok);
        ASSERT_EQ(res.status, BundleStatus::Approved);
        ASSERT_TRUE(res.keyed_seal);
        ASSERT_EQ(res.candidate_sha256, sha256_hex(std::string_view(pred_json)));
        ASSERT_EQ(res.bundle_id.size(), 64u);
        ASSERT_TRUE(res.certificate.validated);
        ASSERT_TRUE(res.certificate.dry_run_passed);
        ASSERT_EQ(res.certificate.dry_run_count, 3u);
        ASSERT_EQ(res.dry_run_results.size(), 3u);
        ASSERT_TRUE(res.diagnostics.empty());

        // Unpack verified bundle & verify zero-copy payload_bytes pointer inside bundle_lite3
        const lite3cpp::BufferView bview(res.bundle_lite3.data(), res.bundle_lite3.size());
        auto unpacked = unpack_verified_bundle(bview, "dendron.predicate.v1", *schema, sealer);
        ASSERT_TRUE(unpacked.ok());
        const VerifiedBundleView& view = unpacked.value();
        ASSERT_EQ(view.version, 1);
        ASSERT_EQ(view.bundle_id, res.bundle_id);
        ASSERT_EQ(view.profile, "dendron.predicate.v1");
        ASSERT_EQ(view.artifact_kind, ArtifactKind::AstModule);
        ASSERT_EQ(view.schema_fingerprint, schema->fingerprint());
        ASSERT_EQ(view.provenance.author_id, "llm-agent-1");
        ASSERT_EQ(view.provenance.created_at_ms, 1700000001000LL);
        ASSERT_EQ(view.provenance.trust_tier, TrustTier::PureReadOnly);
        ASSERT_EQ(view.lifecycle.status, BundleStatus::Approved);
        ASSERT_EQ(view.lifecycle.approver_id, "auto:verified");
        ASSERT_EQ(view.seal.algorithm, "hmac-sha256");
        ASSERT_EQ(view.seal.key_id, "key-pred-1");

        // Zero-copy check: payload_bytes points directly inside res.bundle_lite3
        ASSERT_FALSE(view.payload_bytes.empty());
        const auto buf_lo = reinterpret_cast<std::uintptr_t>(res.bundle_lite3.data());
        const auto buf_hi = buf_lo + res.bundle_lite3.size();
        const auto pay_lo = reinterpret_cast<std::uintptr_t>(view.payload_bytes.data());
        const auto pay_hi = pay_lo + view.payload_bytes.size();
        ASSERT_TRUE(pay_lo >= buf_lo && pay_hi <= buf_hi);

        // Verify canonical payload_lite3 preserves lite3.active.prop for downstream consumers
        const lite3cpp::Buffer payload_buf =
            lite3cpp::Buffer::from_view(view.payload_bytes.data(), view.payload_bytes.size());
        auto dec = decode_lite3(payload_buf, *schema, DecodeOptions{.verify_fingerprint = true});
        ASSERT_TRUE(dec.ok());
        const OpId prop_op = *schema->find_op("lite3.active.prop");
        bool has_prop_node = false;
        for (const Node& n : dec.value().nodes) {
            if (n.op == prop_op) {
                has_prop_node = true;
                break;
            }
        }
        ASSERT_TRUE(has_prop_node);

        // dry_run_bundle executes cleanly with target_active_type
        const TestVector tv{"bundle_run", R"({"amount":500,"status":"paid"})", "",
                            R"({"want_status":"paid"})", "", "", std::nullopt, std::nullopt};
        auto dr = pipeline.dry_run_bundle(bview, tv, sealer, true, nullptr, invoice_type.get());
        ASSERT_TRUE(dr.ok());
        ASSERT_TRUE(dr.value().ok);
        ASSERT_EQ(dr.value().actual_json, "true");
        ASSERT_GT(dr.value().steps_used, 0u);
    }

    // 2. Typo in lite3.active.prop name -> ProfilePolicy diagnostic with ranked candidate hint
    {
        const std::string bad_prop_json = R"({
            "roots": [{"op": "lite3.active.prop", "attrs": {"name": "is_hgh"}}]
        })";
        SynthesisRequest req;
        req.profile_name = "dendron.predicate.v1";
        req.payload_json = bad_prop_json;
        req.author_id = "llm-agent-1";
        req.target_active_type = invoice_type.get();

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.candidate_sha256, sha256_hex(std::string_view(bad_prop_json)));
        ASSERT_TRUE(res.keyed_seal);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::ProfilePolicy);
        ASSERT_EQ(res.diagnostics[0].actual, "is_hgh");
        ASSERT_FALSE(res.diagnostics[0].candidates.empty());
        ASSERT_EQ(res.diagnostics[0].candidates[0], "is_high");
    }

    // 3. Disallowed op (lite3.lens.set) -> ProfilePolicy rejection with allowed op suggestion
    {
        const std::string disallowed_json = R"({
            "roots": [{
                "op": "lite3.lens.set",
                "attrs": {"key": "hacked"},
                "children": {"value": {"op": "core.literal.bool", "attrs": {"value": true}}}
            }]
        })";
        SynthesisRequest req;
        req.profile_name = "dendron.predicate.v1";
        req.payload_json = disallowed_json;
        req.author_id = "llm-agent-1";

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.candidate_sha256, sha256_hex(std::string_view(disallowed_json)));
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::ProfilePolicy);
        ASSERT_EQ(res.diagnostics[0].actual, "lite3.lens.set");
        ASSERT_FALSE(res.diagnostics[0].candidates.empty());
        ASSERT_EQ(res.diagnostics[0].candidates[0], "lite3.lens.get");
        ASSERT_FALSE(contains_str(res.diagnostics[0].candidates, "lite3.lens.set"));
    }

    // 4. Wrong schema_fingerprint explicitly provided -> Decode SchemaFingerprintMismatch
    {
        const std::string wrong_fp_json = R"({
            "version": 1,
            "schema_fingerprint": "0xdeadbeefcafebabe",
            "roots": [{"op": "core.literal.bool", "attrs": {"value": true}}]
        })";
        SynthesisRequest req;
        req.profile_name = "dendron.predicate.v1";
        req.payload_json = wrong_fp_json;
        req.author_id = "llm-agent-1";

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::Decode);
        ASSERT_EQ(res.diagnostics[0].error_code, ErrorCode::SchemaFingerprintMismatch);
    }

    // 5. Non-bool root return type -> Validate TypeMismatch
    {
        const std::string int_root_json = R"({
            "roots": [{"op": "core.literal.i64", "attrs": {"value": 42}}]
        })";
        SynthesisRequest req;
        req.profile_name = "dendron.predicate.v1";
        req.payload_json = int_root_json;
        req.author_id = "llm-agent-1";

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::Validate);
        ASSERT_EQ(res.diagnostics[0].error_code, ErrorCode::TypeMismatch);
    }

    // 6. StepLimitExceeded dry-run trap + deterministic candidate_sha256 on failure
    {
        SynthesisProfile tight = *reg.find("dendron.predicate.v1");
        tight.name = "dendron.predicate.tight.v1";
        tight.exec_limits.vm_limits.max_steps = 2;
        ASSERT_TRUE(reg.register_profile(tight).ok());

        const std::string multi_step_json = R"({
            "roots": [{
                "op": "core.logic.all_of",
                "children": [
                    {
                        "op": "core.cmp.gt",
                        "children": {
                            "lhs": {"op": "lite3.lens.get", "attrs": {"path": "a"}},
                            "rhs": {"op": "core.literal.i64", "attrs": {"value": 1}}
                        }
                    },
                    {
                        "op": "core.cmp.gt",
                        "children": {
                            "lhs": {"op": "lite3.lens.get", "attrs": {"path": "b"}},
                            "rhs": {"op": "core.literal.i64", "attrs": {"value": 2}}
                        }
                    }
                ]
            }]
        })";
        SynthesisRequest req;
        req.profile_name = "dendron.predicate.tight.v1";
        req.payload_json = multi_step_json;
        req.author_id = "llm-agent-1";
        req.test_vectors = {
            TestVector{"trap_vec", R"({"a":10,"b":20})", "", "", "", "", "true", true},
        };

        const SynthesisResult res1 = pipeline.verify_and_package(req, sealer);
        const SynthesisResult res2 = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res1.ok);
        ASSERT_EQ(res1.candidate_sha256, sha256_hex(std::string_view(multi_step_json)));
        ASSERT_EQ(res1.candidate_sha256, res2.candidate_sha256);
        ASSERT_EQ(res1.dry_run_results.size(), 1u);
        ASSERT_FALSE(res1.dry_run_results[0].ok);
        ASSERT_TRUE(res1.dry_run_results[0].error.find("StepLimitExceeded") != std::string::npos);
        ASSERT_FALSE(res1.diagnostics.empty());
        ASSERT_EQ(res1.diagnostics[0].stage, SynthStage::DryRun);
    }
}

TEST(pipeline_builtin_lens_redaction_and_output_ceiling) {
    SynthesisRegistry reg;
    register_builtin_profiles(reg);
    SynthesisPipeline pipeline(reg);
    HmacSha256Sealer sealer("key-lens-1", "lens-secret-key-material-987654");
    auto schema = default_lens_schema();

    const std::string redact_lens_json = R"({
        "roots": [{
            "op": "core.control.seq",
            "children": [
                {"op": "lite3.lens.copy_all"},
                {"op": "lite3.lens.drop", "attrs": {"key": "ssn"}}
            ]
        }]
    })";

    // 1. Passing redaction lens with key-order-insensitive canonical expected_json
    {
        SynthesisRequest req;
        req.profile_name = "dendron.lens.v1";
        req.payload_json = redact_lens_json;
        req.author_id = "lens-agent";
        req.test_vectors = {
            TestVector{
                "drop_ssn",
                R"({"name":"Alice","ssn":"123-45-6789","age":34})",
                "",
                "",
                "",
                "",
                R"({"age": 34, "name": "Alice"})",
                true,
            },
        };

        const SynthesisResult res = pipeline.verify_and_package(req, sealer, 1700000002000LL);
        ASSERT_TRUE(res.ok);
        ASSERT_EQ(res.status, BundleStatus::Approved);
        ASSERT_EQ(res.dry_run_results.size(), 1u);
        ASSERT_TRUE(res.dry_run_results[0].ok);

        const lite3cpp::BufferView bview(res.bundle_lite3.data(), res.bundle_lite3.size());
        auto unpacked = unpack_verified_bundle(bview, "dendron.lens.v1", *schema, sealer);
        ASSERT_TRUE(unpacked.ok());
        ASSERT_EQ(unpacked.value().lifecycle.approver_id, "auto:verified");

        const TestVector tv{"dry_run_bundle_lens",
                            R"({"name":"Bob","ssn":"999-99-9999","role":"admin"})",
                            "", "", "", "", std::nullopt, std::nullopt};
        auto dr = pipeline.dry_run_bundle(bview, tv, sealer);
        ASSERT_TRUE(dr.ok());
        ASSERT_TRUE(dr.value().ok);
        const lite3cpp::Buffer out_parsed = lite3cpp::lite3_json::from_json_string(dr.value().actual_json);
        ASSERT_EQ(*out_parsed.try_get_str(0, lite3cpp::HashedKey("name")), "Bob");
        ASSERT_EQ(*out_parsed.try_get_str(0, lite3cpp::HashedKey("role")), "admin");
        ASSERT_EQ(out_parsed.get_type_noexcept(0, lite3cpp::HashedKey("ssn")), lite3cpp::Type::Invalid);
    }

    // 2. Mismatching expected_json fails at DryRun with structured expected/actual/witness_json
    {
        SynthesisRequest req;
        req.profile_name = "dendron.lens.v1";
        req.payload_json = redact_lens_json;
        req.author_id = "lens-agent";
        req.test_vectors = {
            TestVector{
                "mismatch_vec",
                R"({"name":"Alice","ssn":"123-45-6789"})",
                "",
                "",
                "",
                "",
                R"({"name":"WrongName"})",
                true,
            },
        };

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_FALSE(res.certificate.dry_run_passed);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::DryRun);
        ASSERT_EQ(res.diagnostics[0].code, "DryRunOutputMismatch");
        ASSERT_EQ(res.diagnostics[0].expected, R"({"name":"WrongName"})");
        ASSERT_FALSE(res.diagnostics[0].actual.empty());
        ASSERT_EQ(res.diagnostics[0].witness_json, R"({"name":"Alice","ssn":"123-45-6789"})");
    }

    // 3. max_output_bytes ceiling triggers OutputLimitExceeded
    {
        SynthesisProfile small_out = *reg.find("dendron.lens.v1");
        small_out.name = "dendron.lens.small_out.v1";
        small_out.exec_limits.max_output_bytes = 64;  // Smaller than any populated Lite3 node (96+ bytes)
        ASSERT_TRUE(reg.register_profile(small_out).ok());

        SynthesisRequest req;
        req.profile_name = "dendron.lens.small_out.v1";
        req.payload_json = redact_lens_json;
        req.author_id = "lens-agent";
        req.test_vectors = {
            TestVector{"oversized", R"({"name":"Alice","bio":"a very long biography string exceeding ceiling"})",
                       "", "", "", "", std::nullopt, true},
        };

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.dry_run_results.size(), 1u);
        ASSERT_FALSE(res.dry_run_results[0].ok);
        ASSERT_TRUE(res.dry_run_results[0].error.find("OutputLimitExceeded") != std::string::npos);
    }
}

TEST(pipeline_builtin_active_type_lifecycle_and_governance) {
    SynthesisRegistry reg;
    register_builtin_profiles(reg);
    SynthesisPipeline pipeline(reg);
    HmacSha256Sealer sealer("key-at-1", "active-type-hmac-secret-abcdef");
    auto schema = default_active_schema();

    // Register base mixin type in ActiveTypeRegistry
    ActiveTypeRegistry at_reg;
    {
        const std::string mixin_json = R"({
            "name": "audit.Timestamped",
            "version": "1",
            "fields": [
                {"name": "version_num", "type": "i64", "required": true, "min_i64": 1}
            ]
        })";
        auto mres = ActiveType::compile_json(mixin_json, nullptr, schema);
        ASSERT_TRUE(mres.ok());
        ASSERT_TRUE(at_reg.register_type(mres.value()));
    }

    // Child ActiveType inheriting audit.Timestamped@1 with invariant, property, transition guard, and method
    const std::string order_json = R"({
        "name": "billing.Order",
        "version": "1",
        "mixins": ["audit.Timestamped@1"],
        "fields": [
            {"name": "total", "type": "i64", "required": true, "min_i64": 0},
            {"name": "status", "type": "str", "required": true, "enum": ["open", "paid"]}
        ],
        "invariants": {
            "non_negative_total": {
                "version": 1,
                "roots": [{
                    "op": "core.cmp.gte",
                    "children": {
                        "lhs": {"op": "lite3.lens.get", "attrs": {"path": "total"}},
                        "rhs": {"op": "core.literal.i64", "attrs": {"value": 0}}
                    }
                }]
            }
        },
        "properties": {
            "is_large": {
                "version": 1,
                "roots": [{
                    "op": "core.cmp.gte",
                    "children": {
                        "lhs": {"op": "lite3.lens.get", "attrs": {"path": "total"}},
                        "rhs": {"op": "core.literal.i64", "attrs": {"value": 1000}}
                    }
                }]
            }
        },
        "transition_guards": {
            "monotonic_version": {
                "version": 1,
                "roots": [{
                    "op": "core.cmp.gte",
                    "children": {
                        "lhs": {"op": "lite3.active.new_get", "attrs": {"path": "version_num"}},
                        "rhs": {"op": "lite3.active.old_get", "attrs": {"path": "version_num"}}
                    }
                }]
            }
        },
        "methods": [{
            "name": "mark_paid",
            "precondition": {
                "version": 1,
                "roots": [{
                    "op": "core.cmp.eq",
                    "children": {
                        "lhs": {"op": "lite3.lens.get", "attrs": {"path": "status"}},
                        "rhs": {"op": "core.literal.str", "attrs": {"value": "open"}}
                    }
                }]
            },
            "body": {
                "version": 1,
                "roots": [{
                    "op": "core.control.seq",
                    "children": [
                        {"op": "lite3.lens.copy_all"},
                        {
                            "op": "lite3.lens.set",
                            "attrs": {"key": "status"},
                            "children": {"value": {"op": "core.literal.str", "attrs": {"value": "paid"}}}
                        },
                        {
                            "op": "lite3.lens.set",
                            "attrs": {"key": "version_num"},
                            "children": {
                                "value": {
                                    "op": "core.arith.add",
                                    "children": {
                                        "lhs": {"op": "lite3.lens.get", "attrs": {"path": "version_num"}},
                                        "rhs": {"op": "core.literal.i64", "attrs": {"value": 1}}
                                    }
                                }
                            }
                        }
                    ]
                }]
            }
        }]
    })";

    SynthesisRequest req;
    req.profile_name = "dendron.active_type.v1";
    req.payload_json = order_json;
    req.author_id = "synth-author-1";
    req.active_type_registry = &at_reg;
    req.test_vectors = {
        TestVector{"val_ok", R"({"version_num":1,"total":1200,"status":"open"})", "", "",
                   "validate", "", "true", true},
        TestVector{"val_missing_mixin_field", R"({"total":1200,"status":"open"})", "", "",
                   "validate", "", std::nullopt, false},
        TestVector{"prop_large", R"({"version_num":1,"total":1200,"status":"open"})", "", "",
                   "property", "is_large", "true", true},
        TestVector{"trans_ok", R"({"version_num":1,"total":1200,"status":"open"})",
                   R"({"version_num":2,"total":1200,"status":"paid"})", "",
                   "transition", "", "true", true},
        TestVector{"trans_regress", R"({"version_num":2,"total":1200,"status":"open"})",
                   R"({"version_num":1,"total":1200,"status":"paid"})", "",
                   "transition", "", std::nullopt, false},
        TestVector{"method_pay", R"({"version_num":1,"total":1200,"status":"open"})", "", "",
                   "method", "mark_paid",
                   R"({"status":"paid","total":1200,"version_num":2})", true},
    };

    const SynthesisResult res = pipeline.verify_and_package(req, sealer, 1700000003000LL);
    ASSERT_TRUE(res.ok);
    // StateMutating profile MUST stop at VERIFIED (never auto-approved)
    ASSERT_EQ(res.status, BundleStatus::Verified);
    ASSERT_EQ(res.dry_run_results.size(), 6u);

    const lite3cpp::BufferView verified_view(res.bundle_lite3.data(), res.bundle_lite3.size());

    // unpack_verified_bundle rejects VERIFIED by default (allow_verified_only = false)
    ASSERT_FALSE(unpack_verified_bundle(verified_view, "dendron.active_type.v1", *schema, sealer).ok());

    // Pre-approval dry_run_bundle SUCCEEDS on VERIFIED bundle!
    {
        const TestVector pre_tv{"pre_approval_method",
                                R"({"version_num":5,"total":50,"status":"open"})",
                                "", "", "method", "mark_paid", std::nullopt, std::nullopt};
        auto dr = pipeline.dry_run_bundle(verified_view, pre_tv, sealer, true, &at_reg, nullptr);
        ASSERT_TRUE(dr.ok());
        ASSERT_TRUE(dr.value().ok);
        const lite3cpp::Buffer out = lite3cpp::lite3_json::from_json_string(dr.value().actual_json);
        ASSERT_EQ(*out.try_get_str(0, lite3cpp::HashedKey("status")), "paid");
        ASSERT_EQ(*out.try_get_i64(0, lite3cpp::HashedKey("version_num")), 6);
    }

    // Separation of duties: self-approval & empty approver_id MUST fail closed
    ASSERT_FALSE(approve_bundle(verified_view, "synth-author-1", sealer, 1700000004000LL).ok());
    ASSERT_FALSE(approve_bundle(verified_view, "", sealer, 1700000004000LL).ok());

    // Independent approval succeeds
    auto approved_res = approve_bundle(verified_view, "reviewer-alice", sealer, 1700000004000LL);
    ASSERT_TRUE(approved_res.ok());
    const lite3cpp::BufferView approved_view = approved_res.value().view();

    // Re-approving an already-APPROVED bundle fails closed
    ASSERT_FALSE(approve_bundle(approved_view, "reviewer-bob", sealer, 1700000005000LL).ok());

    // unpack_verified_bundle accepts APPROVED bundle
    auto unpacked = unpack_verified_bundle(approved_view, "dendron.active_type.v1", *schema, sealer);
    ASSERT_TRUE(unpacked.ok());
    ASSERT_EQ(unpacked.value().lifecycle.status, BundleStatus::Approved);
    ASSERT_EQ(unpacked.value().lifecycle.approver_id, "reviewer-alice");
    ASSERT_EQ(unpacked.value().lifecycle.approved_at_ms, 1700000004000LL);

    // Revocation rejects empty revoker_id
    ASSERT_FALSE(revoke_bundle(approved_view, "", "reason", sealer).ok());

    // Valid revocation blocks BOTH unpack_verified_bundle AND dry_run_bundle
    auto revoked_res = revoke_bundle(approved_view, "sec-ops", "critical CVE", sealer);
    ASSERT_TRUE(revoked_res.ok());
    const lite3cpp::BufferView revoked_view = revoked_res.value().view();

    ASSERT_FALSE(unpack_verified_bundle(revoked_view, "dendron.active_type.v1", *schema, sealer).ok());
    UnpackOptions allow_ver_opts;
    allow_ver_opts.allow_verified_only = true;
    ASSERT_FALSE(unpack_verified_bundle(
                     revoked_view, "dendron.active_type.v1", *schema, sealer, allow_ver_opts)
                     .ok());

    const TestVector rev_tv{"revoked_run", R"({"version_num":1,"total":10,"status":"open"})",
                            "", "", "validate", "", std::nullopt, std::nullopt};
    ASSERT_FALSE(pipeline.dry_run_bundle(revoked_view, rev_tv, sealer, true, &at_reg, nullptr).ok());

    // Double-revocation fails closed
    ASSERT_FALSE(revoke_bundle(revoked_view, "sec-ops-2", "again", sealer).ok());

    // inspect_bundle succeeds on REVOKED bundle so auditors can inspect revocation metadata
    auto inspected = inspect_bundle(revoked_view, sealer, true);
    ASSERT_TRUE(inspected.ok());
    ASSERT_EQ(inspected.value().lifecycle.status, BundleStatus::Revoked);
    ASSERT_EQ(inspected.value().lifecycle.revoked_by, "sec-ops");
    ASSERT_EQ(inspected.value().lifecycle.revoke_reason, "critical CVE");
    ASSERT_EQ(inspected.value().lifecycle.approver_id, "reviewer-alice");
}

TEST(bundle_tamper_and_replay_resistance) {
    HmacSha256Sealer sealer("key-sec-1", "strong-hmac-secret-key-material");
    HmacSha256Sealer wrong_secret("key-sec-1", "wrong-hmac-secret-key-material");
    HmacSha256Sealer wrong_kid("key-sec-2", "strong-hmac-secret-key-material");
    Sha256IntegritySealer unkeyed_sealer;

    auto schema = default_active_schema();
    lite3cpp::Buffer sample_payload;
    sample_payload.init_object();
    sample_payload.set_i64(0, lite3cpp::HashedKey("x"), 42);

    ExecutableBundleBuildSpec spec;
    spec.profile = "dendron.predicate.v1";
    spec.artifact_kind = ArtifactKind::AstModule;
    spec.schema_fingerprint = schema->fingerprint();
    spec.payload_lite3 = std::span<const uint8_t>(sample_payload.data(), sample_payload.size());
    spec.exec_limits.vm_limits.max_steps = 5000;
    spec.exec_limits.vm_limits.max_depth = 32;
    spec.exec_limits.vm_limits.max_loop_iterations = 500;
    spec.exec_limits.max_output_bytes = 8192;
    spec.exec_limits.max_bytecode_ops = 1024;
    spec.provenance.author_id = "author-1";
    spec.provenance.parent_bundle_id = "parent-0";
    spec.provenance.created_at_ms = 123456;
    spec.provenance.trust_tier = TrustTier::PureReadOnly;
    spec.certificate.validated = true;
    spec.certificate.dry_run_passed = true;
    spec.certificate.dry_run_count = 1;
    spec.certificate.z3_status = ProofCheckStatus::Proven;
    spec.certificate.checks.push_back(
        ProofCheckResult{"inv1", ProofCheckStatus::Proven, 7, "ok", ""});
    spec.lifecycle.status = BundleStatus::Approved;
    spec.lifecycle.approver_id = "reviewer-1";
    spec.lifecycle.approved_at_ms = 123500;

    auto base_res = encode_executable_bundle(spec, sealer);
    ASSERT_TRUE(base_res.ok());
    const lite3cpp::Buffer& base_buf = base_res.value();

    // Baseline unpack succeeds + exact Spec §5.1 bundle_id formula match
    auto base_unpacked = unpack_verified_bundle(base_buf.view(), "dendron.predicate.v1", *schema, sealer);
    ASSERT_TRUE(base_unpacked.ok());
    {
        const std::string fp_hex = format_fp_hex(schema->fingerprint());
        const std::string pay_sha = sha256_hex(spec.payload_lite3);
        std::string id_preimage("dendron.synth.id.v1", 19);
        id_preimage.push_back('\0');
        id_preimage.append("dendron.predicate.v1");
        id_preimage.push_back('\0');
        id_preimage.append(fp_hex);
        id_preimage.push_back('\0');
        id_preimage.append(pay_sha);
        ASSERT_EQ(base_unpacked.value().bundle_id, sha256_hex(std::string_view(id_preimage)));
    }

    // 0. PROPOSED bundle rejected by both unpack_verified_bundle (even with allow_verified_only) and dry_run_bundle
    {
        SynthesisRegistry tmp_reg;
        register_builtin_profiles(tmp_reg);
        SynthesisPipeline tmp_pipe(tmp_reg);

        ExecutableBundleBuildSpec prop_spec = spec;
        prop_spec.lifecycle.status = BundleStatus::Proposed;
        prop_spec.lifecycle.approver_id.clear();
        auto prop_buf = encode_executable_bundle(prop_spec, sealer);
        ASSERT_TRUE(prop_buf.ok());

        ASSERT_FALSE(
            unpack_verified_bundle(prop_buf.value().view(), "dendron.predicate.v1", *schema, sealer).ok());
        UnpackOptions allow_ver;
        allow_ver.allow_verified_only = true;
        ASSERT_FALSE(unpack_verified_bundle(
                         prop_buf.value().view(), "dendron.predicate.v1", *schema, sealer, allow_ver)
                         .ok());
        const TestVector tv{"prop_run", "{}", "", "", "", "", std::nullopt, std::nullopt};
        ASSERT_FALSE(tmp_pipe.dry_run_bundle(prop_buf.value().view(), tv, sealer).ok());

        // Tampered bundle also rejected by dry_run_bundle
        lite3cpp::Buffer tampered = base_buf;
        const size_t lim_ofs = *tampered.try_get_obj(0, lite3cpp::HashedKey("exec_limits"));
        tampered.set_i64(lim_ofs, lite3cpp::HashedKey("max_steps"), 999999);
        ASSERT_FALSE(tmp_pipe.dry_run_bundle(tampered.view(), tv, sealer).ok());

        // ArtifactKind mismatch rejected fail-closed by dry_run_bundle
        ExecutableBundleBuildSpec wrong_kind_spec = spec;
        wrong_kind_spec.artifact_kind = ArtifactKind::ActiveTypeSpec;
        auto wrong_kind_buf = encode_executable_bundle(wrong_kind_spec, sealer);
        ASSERT_TRUE(wrong_kind_buf.ok());
        ASSERT_FALSE(tmp_pipe.dry_run_bundle(wrong_kind_buf.value().view(), tv, sealer).ok());
    }

    // 1. Tampering lifecycle.status breaks seal
    {
        ExecutableBundleBuildSpec ver_spec = spec;
        ver_spec.lifecycle.status = BundleStatus::Verified;
        ver_spec.lifecycle.approver_id.clear();
        auto ver_buf = encode_executable_bundle(ver_spec, sealer);
        ASSERT_TRUE(ver_buf.ok());

        lite3cpp::Buffer tampered = ver_buf.value();
        const size_t life_ofs = *tampered.try_get_obj(0, lite3cpp::HashedKey("lifecycle"));
        tampered.set_str(life_ofs, lite3cpp::HashedKey("status"), "APPROVED");
        ASSERT_FALSE(unpack_verified_bundle(tampered.view(), "dendron.predicate.v1", *schema, sealer).ok());
        ASSERT_FALSE(inspect_bundle(tampered.view(), sealer, true).ok());
    }

    // 2. Raising exec_limits.max_steps breaks seal
    {
        lite3cpp::Buffer tampered = base_buf;
        const size_t lim_ofs = *tampered.try_get_obj(0, lite3cpp::HashedKey("exec_limits"));
        tampered.set_i64(lim_ofs, lite3cpp::HashedKey("max_steps"), 999999);
        ASSERT_FALSE(unpack_verified_bundle(tampered.view(), "dendron.predicate.v1", *schema, sealer).ok());
    }

    // 3. Mutating a single byte of payload_lite3 breaks verification
    {
        lite3cpp::Buffer tampered = base_buf;
        auto pay_mut = tampered.try_get_bytes_mut(0, lite3cpp::HashedKey("payload_lite3"));
        ASSERT_FALSE(pay_mut.empty());
        pay_mut[0] ^= std::byte{0x01};
        ASSERT_FALSE(unpack_verified_bundle(tampered.view(), "dendron.predicate.v1", *schema, sealer).ok());
    }

    // 4. Mutating provenance, verification checks, bundle_id, profile, schema_fingerprint all break seal
    {
        lite3cpp::Buffer t_prov = base_buf;
        const size_t p_ofs = *t_prov.try_get_obj(0, lite3cpp::HashedKey("provenance"));
        t_prov.set_str(p_ofs, lite3cpp::HashedKey("author_id"), "evil-author");
        ASSERT_FALSE(inspect_bundle(t_prov.view(), sealer, true).ok());

        lite3cpp::Buffer t_chk = base_buf;
        const size_t v_ofs = *t_chk.try_get_obj(0, lite3cpp::HashedKey("verification"));
        const size_t c_arr = *t_chk.try_get_arr(v_ofs, lite3cpp::HashedKey("checks"));
        const size_t c0 = *t_chk.arr_try_get_obj(c_arr, 0);
        t_chk.set_str(c0, lite3cpp::HashedKey("detail"), "tampered");
        ASSERT_FALSE(inspect_bundle(t_chk.view(), sealer, true).ok());

        lite3cpp::Buffer t_bid = base_buf;
        t_bid.set_str(0, lite3cpp::HashedKey("bundle_id"),
                      "0000000000000000000000000000000000000000000000000000000000000000");
        ASSERT_FALSE(inspect_bundle(t_bid.view(), sealer, true).ok());

        lite3cpp::Buffer t_prof = base_buf;
        t_prof.set_str(0, lite3cpp::HashedKey("profile"), "other.profile");
        ASSERT_FALSE(inspect_bundle(t_prof.view(), sealer, true).ok());

        lite3cpp::Buffer t_fp = base_buf;
        t_fp.set_str(0, lite3cpp::HashedKey("schema_fingerprint"), "0x0000000000000001");
        ASSERT_FALSE(inspect_bundle(t_fp.view(), sealer, true).ok());
    }

    // 5. Wrong HMAC secret or wrong key_id rejected
    ASSERT_FALSE(unpack_verified_bundle(base_buf.view(), "dendron.predicate.v1", *schema, wrong_secret).ok());
    ASSERT_FALSE(unpack_verified_bundle(base_buf.view(), "dendron.predicate.v1", *schema, wrong_kid).ok());

    // 6. Unkeyed bundle rejected when require_keyed_seal = true (default), accepted when false
    {
        auto unkeyed_buf = encode_executable_bundle(spec, unkeyed_sealer);
        ASSERT_TRUE(unkeyed_buf.ok());
        ASSERT_FALSE(
            unpack_verified_bundle(unkeyed_buf.value().view(), "dendron.predicate.v1", *schema, unkeyed_sealer)
                .ok());
        ASSERT_FALSE(
            unpack_verified_bundle(unkeyed_buf.value().view(), "dendron.predicate.v1", *schema, sealer)
                .ok());
        UnpackOptions uopts;
        uopts.require_keyed_seal = false;
        ASSERT_TRUE(unpack_verified_bundle(
                        unkeyed_buf.value().view(), "dendron.predicate.v1", *schema, unkeyed_sealer, uopts)
                        .ok());
    }

    // 7. Wrong expected_profile, wrong expected_schema_fp, and all 5 BundleExecLimits ceilings rejected
    ASSERT_FALSE(unpack_verified_bundle(base_buf.view(), "wrong.profile.v1", *schema, sealer).ok());
    ASSERT_FALSE(
        unpack_verified_bundle(base_buf.view(), "dendron.predicate.v1", schema->fingerprint() ^ 1ULL, sealer)
            .ok());
    {
        UnpackOptions o;
        o.max_allowed_limits.vm_limits.max_steps = 1000;  // bundle requires 5000
        ASSERT_FALSE(unpack_verified_bundle(base_buf.view(), "dendron.predicate.v1", *schema, sealer, o).ok());
    }
    {
        UnpackOptions o;
        o.max_allowed_limits.vm_limits.max_depth = 16;  // bundle requires 32
        ASSERT_FALSE(unpack_verified_bundle(base_buf.view(), "dendron.predicate.v1", *schema, sealer, o).ok());
    }
    {
        UnpackOptions o;
        o.max_allowed_limits.vm_limits.max_loop_iterations = 100;  // bundle requires 500
        ASSERT_FALSE(unpack_verified_bundle(base_buf.view(), "dendron.predicate.v1", *schema, sealer, o).ok());
    }
    {
        UnpackOptions o;
        o.max_allowed_limits.max_output_bytes = 4096;  // bundle requires 8192
        ASSERT_FALSE(unpack_verified_bundle(base_buf.view(), "dendron.predicate.v1", *schema, sealer, o).ok());
    }
    {
        UnpackOptions o;
        o.max_allowed_limits.max_bytecode_ops = 512;  // bundle requires 1024
        ASSERT_FALSE(unpack_verified_bundle(base_buf.view(), "dendron.predicate.v1", *schema, sealer, o).ok());
    }

    // 7b. Empty provenance.author_id rejected on encode
    {
        ExecutableBundleBuildSpec no_author = spec;
        no_author.provenance.author_id.clear();
        ASSERT_FALSE(encode_executable_bundle(no_author, sealer).ok());
    }

    // 7c. approve_bundle & revoke_bundle reject Sha256IntegritySealer by default (allow_unkeyed=false)
    //     and succeed when allow_unkeyed=true
    {
        ExecutableBundleBuildSpec unkeyed_ver_spec = spec;
        unkeyed_ver_spec.lifecycle.status = BundleStatus::Verified;
        unkeyed_ver_spec.lifecycle.approver_id.clear();
        auto unkeyed_ver = encode_executable_bundle(unkeyed_ver_spec, unkeyed_sealer);
        ASSERT_TRUE(unkeyed_ver.ok());

        // Default allow_unkeyed == false rejects unkeyed approve & revoke
        ASSERT_FALSE(approve_bundle(unkeyed_ver.value().view(), "reviewer-2", unkeyed_sealer, 500).ok());
        ASSERT_FALSE(revoke_bundle(unkeyed_ver.value().view(), "revoker-1", "test", unkeyed_sealer).ok());

        // Explicit allow_unkeyed == true succeeds
        auto unkeyed_appr =
            approve_bundle(unkeyed_ver.value().view(), "reviewer-2", unkeyed_sealer, 500, /*allow_unkeyed=*/true);
        ASSERT_TRUE(unkeyed_appr.ok());
        auto unkeyed_rev =
            revoke_bundle(unkeyed_appr.value().view(), "revoker-1", "test", unkeyed_sealer, /*allow_unkeyed=*/true);
        ASSERT_TRUE(unkeyed_rev.ok());
        auto insp = inspect_bundle(unkeyed_rev.value().view(), unkeyed_sealer, /*require_keyed_seal=*/false);
        ASSERT_TRUE(insp.ok());
        ASSERT_EQ(insp.value().lifecycle.status, BundleStatus::Revoked);
    }

    // 8. Invalid & moved-from HmacSha256Sealer rejected on encode_executable_bundle
    {
        HmacSha256Sealer invalid_sealer("k", "");
        ASSERT_FALSE(invalid_sealer.valid());
        ASSERT_FALSE(encode_executable_bundle(spec, invalid_sealer).ok());

        HmacSha256Sealer transient("k-move", "secret-move");
        HmacSha256Sealer moved_target(std::move(transient));
        ASSERT_FALSE(transient.valid());
        ASSERT_TRUE(moved_target.valid());
        ASSERT_FALSE(encode_executable_bundle(spec, transient).ok());
        ASSERT_TRUE(encode_executable_bundle(spec, moved_target).ok());
    }
}

TEST(pipeline_custom_envelope_and_formal_proof_gate) {
    struct CompiledRuleset {
        std::vector<std::pair<std::string, std::string>> rules;  // (id, action)
    };

    SynthesisRegistry reg;
    auto schema = default_lens_schema();

    SynthesisProfile custom;
    custom.name = "gov.ruleset.v1";
    custom.description = "Custom multi-rule governance envelope";
    custom.artifact_kind = ArtifactKind::CustomEnvelope;
    custom.schema = schema;
    custom.trust_tier = TrustTier::Governance;
    custom.auto_approve_verified = false;
    custom.custom_schema_builder = [](const SynthesisProfile&,
                                      const JsonSchemaOptions&,
                                      std::string_view defs_json) {
        return Result<std::string>::success(
            R"({"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","$defs":)" +
            std::string(defs_json) + "}");
    };
    custom.custom_envelope_codec = [](const SynthesisProfile&,
                                      std::string_view input_json,
                                      std::span<const uint8_t> input_lite3,
                                      const ActiveTypeRegistry*) -> CustomEnvelopeDecodeResult {
        CustomEnvelopeDecodeResult out;
        lite3cpp::Buffer buf;
        try {
            if (!input_json.empty()) {
                lite3cpp::lite3_json::from_json_into(input_json, buf);
            } else {
                buf = lite3cpp::Buffer(input_lite3.data(), input_lite3.size());
            }
        } catch (const std::exception& e) {
            RepairDiagnostic rd;
            rd.stage = SynthStage::Decode;
            rd.error_code = ErrorCode::WireDecodeError;
            rd.code = "RulesetParseError";
            rd.json_path = "$";
            rd.message = e.what();
            out.diagnostics.push_back(std::move(rd));
            return out;
        }

        const auto rules_ofs = buf.try_get_arr(0, lite3cpp::HashedKey("rules"));
        if (!rules_ofs.has_value()) {
            RepairDiagnostic rd;
            rd.stage = SynthStage::Decode;
            rd.error_code = ErrorCode::WireDecodeError;
            rd.code = "MissingRulesArray";
            rd.json_path = "$.rules";
            rd.message = "Custom envelope missing 'rules' array";
            out.diagnostics.push_back(std::move(rd));
            return out;
        }

        auto compiled = std::make_shared<CompiledRuleset>();
        const uint32_t n = buf.view().arr_size(*rules_ofs);
        for (uint32_t i = 0; i < n; ++i) {
            const auto r_ofs = buf.arr_try_get_obj(*rules_ofs, i);
            const auto id = r_ofs ? buf.try_get_str(*r_ofs, lite3cpp::HashedKey("id")) : std::nullopt;
            const auto action =
                r_ofs ? buf.try_get_str(*r_ofs, lite3cpp::HashedKey("action")) : std::nullopt;
            if (!id || !action || (*action != "allow" && *action != "deny")) {
                RepairDiagnostic rd;
                rd.stage = SynthStage::Validate;
                rd.error_code = ErrorCode::EnumConstraintViolation;
                rd.code = "InvalidRuleAction";
                rd.json_path = "$.rules[" + std::to_string(i) + "].action";
                rd.message = "Rule action must be 'allow' or 'deny'";
                rd.expected = "allow|deny";
                rd.actual = action ? std::string(*action) : std::string("<missing>");
                rd.candidates = {"allow", "deny"};
                out.diagnostics.push_back(std::move(rd));
                return out;
            }
            compiled->rules.emplace_back(std::string(*id), std::string(*action));
        }

        out.ok = true;
        out.custom_compiled = std::move(compiled);
        out.canonical_payload_lite3 = buf.release();
        return out;
    };
    custom.dry_run_evaluator = [](const SynthesisProfile&,
                                  const CompiledArtifact& art,
                                  const TestVector& vec,
                                  const BundleExecLimits&,
                                  const ActiveType*) -> DryRunResult {
        DryRunResult dr;
        dr.name = vec.name;
        const auto* rs = static_cast<const CompiledRuleset*>(art.custom_compiled.get());
        if (!rs) {
            dr.error = "Missing compiled ruleset";
            return dr;
        }
        for (const auto& [rid, action] : rs->rules) {
            if (rid == vec.target_name) {
                dr.ok = true;
                dr.actual_json = "\"" + action + "\"";
                return dr;
            }
        }
        dr.error = "Rule not found";
        return dr;
    };
    ASSERT_TRUE(reg.register_profile(custom).ok());

    SynthesisPipeline pipeline(reg);
    HmacSha256Sealer sealer("key-gov-1", "governance-secret-key-material");

    // 1. Invalid custom envelope returns structured RepairDiagnostics
    {
        SynthesisRequest req;
        req.profile_name = "gov.ruleset.v1";
        req.payload_json = R"({"rules":[{"id":"r1","action":"permit"}]})";
        req.author_id = "policy-agent";

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.diagnostics.size(), 1u);
        ASSERT_EQ(res.diagnostics[0].code, "InvalidRuleAction");
        ASSERT_EQ(res.diagnostics[0].json_path, "$.rules[0].action");
        ASSERT_EQ(res.diagnostics[0].actual, "permit");
        ASSERT_EQ(res.diagnostics[0].candidates.size(), 2u);
    }

    // 2. Formal proof gate: Counterexample fails closed with witness_json
    {
        ASSERT_TRUE(reg.set_formal_verifier(
            "gov.ruleset.v1",
            [](const SynthesisProfile&,
               const CompiledArtifact&,
               const std::vector<SafetyInvariantSpec>&,
               uint32_t,
               const ActiveTypeRegistry*,
               const ActiveType*) {
                return std::vector<ProofCheckResult>{
                    ProofCheckResult{"no_open_default", ProofCheckStatus::Counterexample, 12,
                                     "Default allow violated", R"({"rule":"r2"})"},
                };
            }).ok());

        SynthesisRequest req;
        req.profile_name = "gov.ruleset.v1";
        req.payload_json = R"({"rules":[{"id":"r1","action":"allow"},{"id":"r2","action":"deny"}]})";
        req.author_id = "policy-agent";

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Counterexample);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::FormalProof);
        ASSERT_EQ(res.diagnostics[0].code, "Z3Counterexample");
        ASSERT_EQ(res.diagnostics[0].witness_json, R"({"rule":"r2"})");
    }

    // 3. Formal proof gate: Unknown fails when require_exact_proof == true
    {
        SynthesisProfile exact_prof = *reg.find("gov.ruleset.v1");
        exact_prof.require_exact_proof = true;
        exact_prof.formal_verifier = [](const SynthesisProfile&,
                                        const CompiledArtifact&,
                                        const std::vector<SafetyInvariantSpec>&,
                                        uint32_t,
                                        const ActiveTypeRegistry*,
                                        const ActiveType*) {
            return std::vector<ProofCheckResult>{
                ProofCheckResult{"timeout_check", ProofCheckStatus::Unknown, 5000, "Z3 timeout", ""},
            };
        };
        ASSERT_TRUE(reg.replace_profile(exact_prof).ok());

        SynthesisRequest req;
        req.profile_name = "gov.ruleset.v1";
        req.payload_json = R"({"rules":[{"id":"r1","action":"deny"}]})";
        req.author_id = "policy-agent";

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Unknown);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::FormalProof);
        ASSERT_EQ(res.diagnostics[0].code, "ProofUnknown");
    }

    // 4. Valid CustomEnvelope with Proven formal check -> VERIFIED -> approve -> unpack -> dry_run_bundle
    {
        SynthesisProfile proven_prof = *reg.find("gov.ruleset.v1");
        proven_prof.require_exact_proof = true;
        proven_prof.formal_verifier = [](const SynthesisProfile&,
                                         const CompiledArtifact&,
                                         const std::vector<SafetyInvariantSpec>&,
                                         uint32_t,
                                         const ActiveTypeRegistry*,
                                         const ActiveType*) {
            return std::vector<ProofCheckResult>{
                ProofCheckResult{"policy_safety", ProofCheckStatus::Proven, 4, "UNSAT", ""},
            };
        };
        ASSERT_TRUE(reg.replace_profile(proven_prof).ok());

        SynthesisRequest req;
        req.profile_name = "gov.ruleset.v1";
        req.payload_json = R"({"rules":[{"id":"r1","action":"allow"},{"id":"r2","action":"deny"}]})";
        req.author_id = "policy-agent";
        req.test_vectors = {
            TestVector{"check_r1", "", "", "", "", "r1", R"("allow")", true},
            TestVector{"check_r2", "", "", "", "", "r2", R"("deny")", true},
        };

        const SynthesisResult res = pipeline.verify_and_package(req, sealer, 1700000009000LL);
        ASSERT_TRUE(res.ok);
        ASSERT_EQ(res.status, BundleStatus::Verified);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Proven);
        ASSERT_EQ(res.certificate.checks.size(), 1u);

        const lite3cpp::BufferView vview(res.bundle_lite3.data(), res.bundle_lite3.size());
        auto approved = approve_bundle(vview, "security-board", sealer, 1700000010000LL);
        ASSERT_TRUE(approved.ok());

        auto unpacked =
            unpack_verified_bundle(approved.value().view(), "gov.ruleset.v1", *schema, sealer);
        ASSERT_TRUE(unpacked.ok());
        ASSERT_EQ(unpacked.value().artifact_kind, ArtifactKind::CustomEnvelope);
        ASSERT_EQ(unpacked.value().certificate.z3_status, ProofCheckStatus::Proven);
        ASSERT_EQ(unpacked.value().certificate.checks.size(), 1u);
        ASSERT_EQ(unpacked.value().certificate.checks[0].name, "policy_safety");

        const TestVector tv{"bundle_rule_r2", "", "", "", "", "r2", std::nullopt, std::nullopt};
        auto dr = pipeline.dry_run_bundle(approved.value().view(), tv, sealer);
        ASSERT_TRUE(dr.ok());
        ASSERT_TRUE(dr.value().ok);
        ASSERT_EQ(dr.value().actual_json, R"("deny")");
    }

    // 5. Formal proof gate: Unknown SUCCEEDS when require_exact_proof == false
    {
        SynthesisProfile soft_prof = *reg.find("gov.ruleset.v1");
        soft_prof.require_exact_proof = false;
        soft_prof.formal_verifier = [](const SynthesisProfile&,
                                       const CompiledArtifact&,
                                       const std::vector<SafetyInvariantSpec>&,
                                       uint32_t,
                                       const ActiveTypeRegistry*,
                                       const ActiveType*) {
            return std::vector<ProofCheckResult>{
                ProofCheckResult{"nonlinear_check", ProofCheckStatus::Unknown, 250, "solver unknown", ""},
            };
        };
        ASSERT_TRUE(reg.replace_profile(soft_prof).ok());

        SynthesisRequest req;
        req.profile_name = "gov.ruleset.v1";
        req.payload_json = R"({"rules":[{"id":"r1","action":"deny"}]})";
        req.author_id = "policy-agent";

        const SynthesisResult res = pipeline.verify_and_package(req, sealer, 1700000011000LL);
        ASSERT_TRUE(res.ok);
        ASSERT_EQ(res.status, BundleStatus::Verified);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Unknown);
        ASSERT_EQ(res.certificate.checks.size(), 1u);
        ASSERT_EQ(res.certificate.checks[0].status, ProofCheckStatus::Unknown);
    }
}

TEST(pipeline_stage_limits_root_arity_and_dedup_diagnostics) {
    SynthesisRegistry reg;
    register_builtin_profiles(reg);
    SynthesisPipeline pipeline(reg);
    HmacSha256Sealer sealer("key-lim-1", "limits-secret-key-material-12345");

    // 1. Root count ArityMismatch produces exact expected range ("1") and actual ("2")
    {
        const std::string two_roots = R"({
            "roots": [
                {"op": "core.literal.bool", "attrs": {"value": true}},
                {"op": "core.literal.bool", "attrs": {"value": false}}
            ]
        })";
        SynthesisRequest req;
        req.profile_name = "dendron.predicate.v1";
        req.payload_json = two_roots;
        req.author_id = "agent-1";

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.diagnostics.size(), 1u);
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::ProfilePolicy);
        ASSERT_EQ(res.diagnostics[0].code, "ArityMismatch");
        ASSERT_EQ(res.diagnostics[0].expected, "1");
        ASSERT_EQ(res.diagnostics[0].actual, "2");
    }

    // 2. Stage 3 max_bytecode_ops ceiling
    {
        SynthesisProfile tiny_bc = *reg.find("dendron.predicate.v1");
        tiny_bc.name = "dendron.predicate.tiny_bc.v1";
        tiny_bc.exec_limits.max_bytecode_ops = 1;
        ASSERT_TRUE(reg.register_profile(tiny_bc).ok());

        const std::string pred_json = R"({
            "roots": [{
                "op": "core.cmp.eq",
                "children": {
                    "lhs": {"op": "lite3.lens.get", "attrs": {"path": "x"}},
                    "rhs": {"op": "core.literal.i64", "attrs": {"value": 10}}
                }
            }]
        })";
        SynthesisRequest req;
        req.profile_name = "dendron.predicate.tiny_bc.v1";
        req.payload_json = pred_json;
        req.author_id = "agent-1";

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::Compile);
        ASSERT_EQ(res.diagnostics[0].error_code, ErrorCode::NodeLimitExceeded);
    }

    // 3. Stage 4 require_dry_run_vectors -> MissingTestVectors
    {
        SynthesisProfile req_vecs = *reg.find("dendron.predicate.v1");
        req_vecs.name = "dendron.predicate.req_vecs.v1";
        req_vecs.require_dry_run_vectors = true;
        ASSERT_TRUE(reg.register_profile(req_vecs).ok());

        SynthesisRequest req;
        req.profile_name = "dendron.predicate.req_vecs.v1";
        req.payload_json = R"({"roots":[{"op":"core.literal.bool","attrs":{"value":true}}]})";
        req.author_id = "agent-1";

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.diagnostics.size(), 1u);
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::DryRun);
        ASSERT_EQ(res.diagnostics[0].code, "MissingTestVectors");
    }

    // 4. ActiveTypeSpec embedded ASTs are deduplicated across def() and flattened_def()
    {
        SynthesisProfile strict_at = *reg.find("dendron.active_type.v1");
        strict_at.name = "dendron.active_type.no_gt.v1";
        strict_at.denied_ops.push_back("core.cmp.gt");
        ASSERT_TRUE(reg.register_profile(strict_at).ok());

        const std::string at_json = R"({
            "name": "test.Dedup",
            "version": "1",
            "fields": [{"name": "x", "type": "i64", "required": true}],
            "invariants": {
                "pos": {
                    "version": 1,
                    "roots": [{
                        "op": "core.cmp.gt",
                        "children": {
                            "lhs": {"op": "lite3.lens.get", "attrs": {"path": "x"}},
                            "rhs": {"op": "core.literal.i64", "attrs": {"value": 0}}
                        }
                    }]
                }
            }
        })";
        SynthesisRequest req;
        req.profile_name = "dendron.active_type.no_gt.v1";
        req.payload_json = at_json;
        req.author_id = "agent-1";

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.diagnostics.size(), 1u);  // Deduplicated: exactly 1 diagnostic, not 2
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::ProfilePolicy);
        ASSERT_EQ(res.diagnostics[0].actual, "core.cmp.gt");
    }

    // 5. Post-inlining expected_root_type check rejects non-bool lite3.active.prop root
    {
        auto schema = default_active_schema();
        const std::string at_json = R"({
            "name": "billing.Metric",
            "version": "1",
            "fields": [{"name": "amount", "type": "i64", "required": true}],
            "properties": {
                "double_amount": {
                    "version": 1,
                    "roots": [{
                        "op": "core.arith.mul",
                        "children": {
                            "lhs": {"op": "core.literal.i64", "attrs": {"value": 2}},
                            "rhs": {"op": "core.literal.i64", "attrs": {"value": 21}}
                        }
                    }]
                }
            }
        })";
        auto at_res = ActiveType::compile_json(at_json, nullptr, schema);
        ASSERT_TRUE(at_res.ok());

        SynthesisRequest req;
        req.profile_name = "dendron.predicate.v1";
        req.payload_json = R"({"roots":[{"op":"lite3.active.prop","attrs":{"name":"double_amount"}}]})";
        req.author_id = "agent-1";
        req.target_active_type = at_res.value().get();

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::Compile);
        ASSERT_EQ(res.diagnostics[0].error_code, ErrorCode::TypeMismatch);
    }

    // 6. ActiveTypeSpec max_bytecode_ops & post-inlining validation_limits enforcement
    {
        const std::string at_json = R"({
            "name": "test.BytecodeCheck",
            "version": "1",
            "fields": [{"name": "x", "type": "i64", "required": true}],
            "properties": {
                "p1": {
                    "version": 1,
                    "roots": [{
                        "op": "core.arith.add",
                        "children": {
                            "lhs": {"op": "lite3.lens.get", "attrs": {"path": "x"}},
                            "rhs": {"op": "core.literal.i64", "attrs": {"value": 1}}
                        }
                    }]
                },
                "p2": {
                    "version": 1,
                    "roots": [{
                        "op": "core.arith.add",
                        "children": {
                            "lhs": {"op": "lite3.active.prop", "attrs": {"name": "p1"}},
                            "rhs": {"op": "lite3.active.prop", "attrs": {"name": "p1"}}
                        }
                    }]
                }
            }
        })";

        // Tight max_bytecode_ops rejects ActiveTypeSpec at Compile stage
        SynthesisProfile tight_bc = *reg.find("dendron.active_type.v1");
        tight_bc.name = "dendron.active_type.tight_bc.v1";
        tight_bc.exec_limits.max_bytecode_ops = 2;
        ASSERT_TRUE(reg.register_profile(tight_bc).ok());

        SynthesisRequest bc_req;
        bc_req.profile_name = "dendron.active_type.tight_bc.v1";
        bc_req.payload_json = at_json;
        bc_req.author_id = "agent-1";
        const SynthesisResult bc_res = pipeline.verify_and_package(bc_req, sealer);
        ASSERT_FALSE(bc_res.ok);
        ASSERT_FALSE(bc_res.diagnostics.empty());
        ASSERT_EQ(bc_res.diagnostics[0].stage, SynthStage::Compile);
        ASSERT_EQ(bc_res.diagnostics[0].error_code, ErrorCode::NodeLimitExceeded);

        // Tight validation_limits.max_nodes catches post-inlined expansion (pre-inlined p2 has 3 nodes,
        // post-inlined p2 has 7 nodes)
        SynthesisProfile tight_nodes = *reg.find("dendron.active_type.v1");
        tight_nodes.name = "dendron.active_type.tight_nodes.v1";
        tight_nodes.validation_limits.max_nodes = 4;
        ASSERT_TRUE(reg.register_profile(tight_nodes).ok());

        SynthesisRequest nodes_req;
        nodes_req.profile_name = "dendron.active_type.tight_nodes.v1";
        nodes_req.payload_json = at_json;
        nodes_req.author_id = "agent-1";
        const SynthesisResult nodes_res = pipeline.verify_and_package(nodes_req, sealer);
        ASSERT_FALSE(nodes_res.ok);
        ASSERT_FALSE(nodes_res.diagnostics.empty());
        ASSERT_EQ(nodes_res.diagnostics[0].stage, SynthStage::Validate);
        ASSERT_EQ(nodes_res.diagnostics[0].error_code, ErrorCode::NodeLimitExceeded);
    }

    // 7. Binary payload_lite3 round-trip for both AstModule and ActiveTypeSpec
    {
        auto schema = default_active_schema();

        // 7a. AstModule binary payload_lite3
        const std::string pred_json = R"({
            "version": 1,
            "roots": [{
                "op": "core.cmp.eq",
                "children": {
                    "lhs": {"op": "lite3.lens.get", "attrs": {"path": "ok"}},
                    "rhs": {"op": "core.literal.bool", "attrs": {"value": true}}
                }
            }]
        })";
        auto dec = decode_json(pred_json, *schema);
        ASSERT_TRUE(dec.ok());
        lite3cpp::Buffer ast_bin;
        ASSERT_TRUE(encode_lite3(dec.value(), *schema, ast_bin).ok());

        SynthesisRequest ast_req;
        ast_req.profile_name = "dendron.predicate.v1";
        ast_req.payload_lite3 = ast_bin.release();
        ast_req.author_id = "binary-agent";
        ast_req.test_vectors = {
            TestVector{"bin_true", R"({"ok":true})", "", "", "", "", "true", true},
            TestVector{"bin_false", R"({"ok":false})", "", "", "", "", "false", true},
        };
        const SynthesisResult ast_res = pipeline.verify_and_package(ast_req, sealer);
        ASSERT_TRUE(ast_res.ok);
        ASSERT_EQ(ast_res.status, BundleStatus::Approved);
        ASSERT_EQ(ast_res.candidate_sha256, sha256_hex(std::span<const uint8_t>(ast_req.payload_lite3)));

        // 7b. ActiveTypeSpec binary payload_lite3
        const std::string at_json = R"({
            "name": "bin.Counter",
            "version": "1",
            "fields": [{"name": "n", "type": "i64", "required": true, "min_i64": 0}]
        })";
        auto compiled_at = ActiveType::compile_json(at_json, nullptr, schema);
        ASSERT_TRUE(compiled_at.ok());
        lite3cpp::Buffer at_bin;
        ASSERT_TRUE(compiled_at.value()->encode_lite3(at_bin).ok());

        SynthesisRequest at_req;
        at_req.profile_name = "dendron.active_type.v1";
        at_req.payload_lite3 = at_bin.release();
        at_req.author_id = "binary-agent";
        at_req.test_vectors = {
            TestVector{"bin_at_ok", R"({"n":5})", "", "", "validate", "", "true", true},
            TestVector{"bin_at_neg", R"({"n":-1})", "", "", "validate", "", std::nullopt, false},
        };
        const SynthesisResult at_res = pipeline.verify_and_package(at_req, sealer);
        ASSERT_TRUE(at_res.ok);
        ASSERT_EQ(at_res.status, BundleStatus::Verified);
        ASSERT_EQ(at_res.candidate_sha256, sha256_hex(std::span<const uint8_t>(at_req.payload_lite3)));
    }

    // 8. Stage 0 request guards + Stage 5 MissingFormalVerifier
    {
        // EmptyInput
        {
            SynthesisRequest req;
            req.profile_name = "dendron.predicate.v1";
            req.author_id = "agent-1";
            const SynthesisResult res = pipeline.verify_and_package(req, sealer);
            ASSERT_FALSE(res.ok);
            ASSERT_EQ(res.diagnostics[0].code, "EmptyInput");
        }
        // AmbiguousInput
        {
            SynthesisRequest req;
            req.profile_name = "dendron.predicate.v1";
            req.payload_json = "{}";
            req.payload_lite3 = {1, 2, 3};
            req.author_id = "agent-1";
            const SynthesisResult res = pipeline.verify_and_package(req, sealer);
            ASSERT_FALSE(res.ok);
            ASSERT_EQ(res.diagnostics[0].code, "AmbiguousInput");
        }
        // MissingAuthorId
        {
            SynthesisRequest req;
            req.profile_name = "dendron.predicate.v1";
            req.payload_json = R"({"roots":[{"op":"core.literal.bool","attrs":{"value":true}}]})";
            const SynthesisResult res = pipeline.verify_and_package(req, sealer);
            ASSERT_FALSE(res.ok);
            ASSERT_EQ(res.diagnostics[0].code, "MissingAuthorId");
        }
        // UnknownProfile
        {
            SynthesisRequest req;
            req.profile_name = "does.not.exist.v1";
            req.payload_json = R"({"roots":[{"op":"core.literal.bool","attrs":{"value":true}}]})";
            req.author_id = "agent-1";
            const SynthesisResult res = pipeline.verify_and_package(req, sealer);
            ASSERT_FALSE(res.ok);
            ASSERT_EQ(res.diagnostics[0].code, "UnknownProfile");
        }
        // InputLimitExceeded
        {
            SynthesisProfile tiny_in = *reg.find("dendron.predicate.v1");
            tiny_in.name = "dendron.predicate.tiny_in.v1";
            tiny_in.max_input_bytes = 16;
            ASSERT_TRUE(reg.register_profile(tiny_in).ok());

            SynthesisRequest req;
            req.profile_name = "dendron.predicate.tiny_in.v1";
            req.payload_json = R"({"roots":[{"op":"core.literal.bool","attrs":{"value":true}}]})";
            req.author_id = "agent-1";
            const SynthesisResult res = pipeline.verify_and_package(req, sealer);
            ASSERT_FALSE(res.ok);
            ASSERT_EQ(res.diagnostics[0].code, "InputLimitExceeded");
        }
        // MissingFormalVerifier (require_exact_proof == true with formal_verifier == nullptr)
        {
            SynthesisProfile no_fv = *reg.find("dendron.predicate.v1");
            no_fv.name = "dendron.predicate.no_fv.v1";
            no_fv.require_exact_proof = true;
            no_fv.formal_verifier = nullptr;
            ASSERT_TRUE(reg.register_profile(no_fv).ok());

            SynthesisRequest req;
            req.profile_name = "dendron.predicate.no_fv.v1";
            req.payload_json = R"({"roots":[{"op":"core.literal.bool","attrs":{"value":true}}]})";
            req.author_id = "agent-1";
            const SynthesisResult res = pipeline.verify_and_package(req, sealer);
            ASSERT_FALSE(res.ok);
            ASSERT_EQ(res.diagnostics[0].stage, SynthStage::FormalProof);
            ASSERT_EQ(res.diagnostics[0].code, "MissingFormalVerifier");
        }
    }

    // 9. ExecLoopLimitExceeded dry-run trap
    {
        SynthesisProfile tight_loop = *reg.find("dendron.lens.v1");
        tight_loop.name = "dendron.lens.tight_loop.v1";
        tight_loop.exec_limits.vm_limits.max_loop_iterations = 2;
        ASSERT_TRUE(reg.register_profile(tight_loop).ok());

        const std::string loop_lens_json = R"({
            "roots": [{
                "op": "core.control.for_each",
                "attrs": {"var": "item"},
                "children": {
                    "iterable": {"op": "core.literal.list", "attrs": {"value": [1, 2, 3, 4, 5]}},
                    "body": {
                        "op": "lite3.lens.set",
                        "attrs": {"key": "last"},
                        "children": {"value": {"op": "core.control.var", "attrs": {"name": "item"}}}
                    }
                }
            }]
        })";
        SynthesisRequest req;
        req.profile_name = "dendron.lens.tight_loop.v1";
        req.payload_json = loop_lens_json;
        req.author_id = "agent-1";
        req.test_vectors = {
            TestVector{"loop_trap", "{}", "", "", "", "", std::nullopt, true},
        };
        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.dry_run_results.size(), 1u);
        ASSERT_FALSE(res.dry_run_results[0].ok);
        ASSERT_TRUE(res.dry_run_results[0].error.find("ExecLoopLimitExceeded") != std::string::npos);
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::DryRun);
    }
}
