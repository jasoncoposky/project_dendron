#include "dendron/synth_z3.hpp"

#include "dendron/active_lite3.hpp"
#include "json.hpp"
#include "node.hpp"
#include "test_main.hpp"

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

using namespace dendron;
using namespace dendron::synth;

namespace {

std::optional<lite3cpp::Buffer> try_parse_witness_object(const std::string& witness_json) {
    if (witness_json.empty()) {
        return std::nullopt;
    }
    try {
        lite3cpp::Buffer buf = lite3cpp::lite3_json::from_json_string(witness_json);
        if (buf.size() < lite3cpp::config::node_size) {
            return std::nullopt;
        }
        const auto* root_packed = reinterpret_cast<const lite3cpp::PackedNodeLayout*>(buf.data());
        if (lite3cpp::NodeView(root_packed).type() != lite3cpp::Type::Object) {
            return std::nullopt;
        }
        return buf;
    } catch (...) {
        return std::nullopt;
    }
}

const ProofCheckResult* find_check(const VerificationCertificate& cert, std::string_view name) {
    for (const ProofCheckResult& c : cert.checks) {
        if (c.name == name) {
            return &c;
        }
    }
    return nullptr;
}

HmacSha256Sealer make_test_sealer() {
    return HmacSha256Sealer("test-key-1", "super-secret-z3-signing-key-2026");
}

}  // namespace

// ============================================================================
// 1. ActiveType: valid invariant + preserving method + caller safety invariants
// ============================================================================

TEST(synth_z3_active_type_valid_invariant_and_preserving_method) {
    SynthesisRegistry reg;
    register_builtin_profiles(reg);
    attach_builtin_z3_verifiers(reg);
    SynthesisPipeline pipeline(reg);
    auto sealer = make_test_sealer();

    const std::string account_json = R"({
        "name": "bank.Account",
        "version": "1",
        "fields": [
            {"name": "balance", "type": "i64", "required": true, "min_i64": 0},
            {"name": "status", "type": "str", "required": true, "enum": ["open", "frozen"]}
        ],
        "invariants": {
            "non_negative": {
                "version": 1,
                "roots": [{
                    "op": "core.cmp.gte",
                    "children": {
                        "lhs": {"op": "lite3.lens.get", "attrs": {"path": "balance"}},
                        "rhs": {"op": "core.literal.i64", "attrs": {"value": 0}}
                    }
                }]
            }
        },
        "transition_guards": {
            "frozen_balance_immutable": {
                "version": 1,
                "roots": [{
                    "op": "core.logic.any_of",
                    "children": [
                        {
                            "op": "core.cmp.neq",
                            "children": {
                                "lhs": {"op": "lite3.active.old_get", "attrs": {"path": "status"}},
                                "rhs": {"op": "core.literal.str", "attrs": {"value": "frozen"}}
                            }
                        },
                        {
                            "op": "core.cmp.eq",
                            "children": {
                                "lhs": {"op": "lite3.active.new_get", "attrs": {"path": "balance"}},
                                "rhs": {"op": "lite3.active.old_get", "attrs": {"path": "balance"}}
                            }
                        }
                    ]
                }]
            }
        },
        "methods": [
            {
                "name": "deposit",
                "precondition": {
                    "version": 1,
                    "roots": [{
                        "op": "core.logic.all_of",
                        "children": [
                            {
                                "op": "core.cmp.eq",
                                "children": {
                                    "lhs": {"op": "lite3.lens.get", "attrs": {"path": "status"}},
                                    "rhs": {"op": "core.literal.str", "attrs": {"value": "open"}}
                                }
                            },
                            {
                                "op": "core.cmp.gt",
                                "children": {
                                    "lhs": {"op": "lite3.lens.ctx_get", "attrs": {"path": "amount"}},
                                    "rhs": {"op": "core.literal.i64", "attrs": {"value": 0}}
                                }
                            }
                        ]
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
                                "attrs": {"key": "balance"},
                                "children": {
                                    "value": {
                                        "op": "core.arith.add",
                                        "children": {
                                            "lhs": {"op": "lite3.lens.get", "attrs": {"path": "balance"}},
                                            "rhs": {"op": "lite3.lens.ctx_get", "attrs": {"path": "amount"}}
                                        }
                                    }
                                }
                            }
                        ]
                    }]
                }
            }
        ]
    })";

    SynthesisRequest req;
    req.profile_name = "dendron.active_type.v1";
    req.payload_json = account_json;
    req.author_id = "synth-agent";
    req.safety_invariants = {
        SafetyInvariantSpec{
            "balance_not_negative",
            "",
            R"({"roots":[{"op":"core.cmp.gte","children":{"lhs":{"op":"lite3.lens.get","attrs":{"path":"balance"}},"rhs":{"op":"core.literal.i64","attrs":{"value":0}}}}]})",
        },
        SafetyInvariantSpec{
            "frozen_stays_unchanged",
            R"({"roots":[{"op":"core.cmp.eq","children":{"lhs":{"op":"lite3.active.old_get","attrs":{"path":"status"}},"rhs":{"op":"core.literal.str","attrs":{"value":"frozen"}}}}]})",
            R"({"roots":[{"op":"core.cmp.eq","children":{"lhs":{"op":"lite3.active.new_get","attrs":{"path":"balance"}},"rhs":{"op":"lite3.active.old_get","attrs":{"path":"balance"}}}}]})",
        },
    };

    const SynthesisResult res = pipeline.verify_and_package(req, sealer);
    ASSERT_TRUE(res.ok);
    ASSERT_EQ(res.status, BundleStatus::Verified);
    ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Proven);

    const ProofCheckResult* sat = find_check(res.certificate, "satisfiable");
    ASSERT_TRUE(sat != nullptr);
    ASSERT_EQ(sat->status, ProofCheckStatus::Proven);

    const ProofCheckResult* mp = find_check(res.certificate, "method_preservation:deposit");
    ASSERT_TRUE(mp != nullptr);
    ASSERT_EQ(mp->status, ProofCheckStatus::Proven);

    const ProofCheckResult* si1 = find_check(res.certificate, "balance_not_negative");
    ASSERT_TRUE(si1 != nullptr);
    ASSERT_EQ(si1->status, ProofCheckStatus::Proven);

    const ProofCheckResult* si2 = find_check(res.certificate, "frozen_stays_unchanged");
    ASSERT_TRUE(si2 != nullptr);
    ASSERT_EQ(si2->status, ProofCheckStatus::Proven);
}

// ============================================================================
// 2. ActiveType: buggy method violating invariant -> Counterexample + JSON witness
// ============================================================================

TEST(synth_z3_active_type_buggy_method_counterexample) {
    SynthesisRegistry reg;
    register_builtin_profiles(reg);
    attach_builtin_z3_verifiers(reg);
    SynthesisPipeline pipeline(reg);
    auto sealer = make_test_sealer();

    const std::string buggy_json = R"({
        "name": "bank.BuggyAccount",
        "version": "1",
        "fields": [
            {"name": "balance", "type": "i64", "required": true, "min_i64": 0}
        ],
        "methods": [
            {
                "name": "withdraw_unchecked",
                "precondition": {
                    "version": 1,
                    "roots": [{
                        "op": "core.cmp.gt",
                        "children": {
                            "lhs": {"op": "lite3.lens.ctx_get", "attrs": {"path": "amount"}},
                            "rhs": {"op": "core.literal.i64", "attrs": {"value": 0}}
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
                                "attrs": {"key": "balance"},
                                "children": {
                                    "value": {
                                        "op": "core.arith.sub",
                                        "children": {
                                            "lhs": {"op": "lite3.lens.get", "attrs": {"path": "balance"}},
                                            "rhs": {"op": "lite3.lens.ctx_get", "attrs": {"path": "amount"}}
                                        }
                                    }
                                }
                            }
                        ]
                    }]
                }
            }
        ]
    })";

    SynthesisRequest req;
    req.profile_name = "dendron.active_type.v1";
    req.payload_json = buggy_json;
    req.author_id = "synth-agent";

    const SynthesisResult res = pipeline.verify_and_package(req, sealer);
    ASSERT_FALSE(res.ok);
    ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Counterexample);

    const ProofCheckResult* mp = find_check(res.certificate, "method_preservation:withdraw_unchecked");
    ASSERT_TRUE(mp != nullptr);
    ASSERT_EQ(mp->status, ProofCheckStatus::Counterexample);

    ASSERT_FALSE(res.diagnostics.empty());
    ASSERT_EQ(res.diagnostics[0].stage, SynthStage::FormalProof);
    ASSERT_EQ(res.diagnostics[0].code, "Z3Counterexample");

    const auto witness = try_parse_witness_object(res.diagnostics[0].witness_json);
    ASSERT_TRUE(witness.has_value());
    const auto old_ofs = witness->try_get_obj(0, lite3cpp::HashedKey("old"));
    const auto new_ofs = witness->try_get_obj(0, lite3cpp::HashedKey("new"));
    const auto ctx_ofs = witness->try_get_obj(0, lite3cpp::HashedKey("ctx"));
    ASSERT_TRUE(old_ofs.has_value());
    ASSERT_TRUE(new_ofs.has_value());
    ASSERT_TRUE(ctx_ofs.has_value());
    const auto new_bal = witness->try_get_i64(*new_ofs, lite3cpp::HashedKey("balance"));
    ASSERT_TRUE(new_bal.has_value());
    ASSERT_TRUE(*new_bal < 0);
}

// ============================================================================
// 3. ActiveType: contradictory invariants (x > 10 && x < 5) -> fails satisfiable
// ============================================================================

TEST(synth_z3_active_type_contradictory_invariants_unsat) {
    SynthesisRegistry reg;
    register_builtin_profiles(reg);
    attach_builtin_z3_verifiers(reg);
    SynthesisPipeline pipeline(reg);
    auto sealer = make_test_sealer();

    const std::string impossible_json = R"({
        "name": "test.Impossible",
        "version": "1",
        "fields": [
            {"name": "x", "type": "i64", "required": true}
        ],
        "invariants": {
            "contradiction": {
                "version": 1,
                "roots": [{
                    "op": "core.logic.all_of",
                    "children": [
                        {
                            "op": "core.cmp.gt",
                            "children": {
                                "lhs": {"op": "lite3.lens.get", "attrs": {"path": "x"}},
                                "rhs": {"op": "core.literal.i64", "attrs": {"value": 10}}
                            }
                        },
                        {
                            "op": "core.cmp.lt",
                            "children": {
                                "lhs": {"op": "lite3.lens.get", "attrs": {"path": "x"}},
                                "rhs": {"op": "core.literal.i64", "attrs": {"value": 5}}
                            }
                        }
                    ]
                }]
            }
        }
    })";

    SynthesisRequest req;
    req.profile_name = "dendron.active_type.v1";
    req.payload_json = impossible_json;
    req.author_id = "synth-agent";

    const SynthesisResult res = pipeline.verify_and_package(req, sealer);
    ASSERT_FALSE(res.ok);
    ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Counterexample);

    const ProofCheckResult* sat = find_check(res.certificate, "satisfiable");
    ASSERT_TRUE(sat != nullptr);
    ASSERT_EQ(sat->status, ProofCheckStatus::Counterexample);

    ASSERT_FALSE(res.diagnostics.empty());
    ASSERT_EQ(res.diagnostics[0].stage, SynthStage::FormalProof);
    ASSERT_EQ(res.diagnostics[0].code, "Z3Counterexample");
    ASSERT_TRUE(try_parse_witness_object(res.diagnostics[0].witness_json).has_value());
}

// ============================================================================
// 4. ActiveType: migration soundness (v1 -> v2 via ActiveTypeRegistry*)
// ============================================================================

TEST(synth_z3_active_type_migration_soundness) {
    SynthesisRegistry reg;
    register_builtin_profiles(reg);
    attach_builtin_z3_verifiers(reg);
    SynthesisPipeline pipeline(reg);
    auto sealer = make_test_sealer();

    ActiveTypeRegistry at_reg;
    const std::string v1_json = R"({
        "name": "ledger.Wallet",
        "version": "1",
        "fields": [
            {"name": "dollars", "type": "i64", "required": true, "min_i64": 0}
        ]
    })";
    auto v1_res = ActiveType::compile_json(v1_json);
    ASSERT_TRUE(v1_res.ok());
    ASSERT_TRUE(at_reg.register_type(v1_res.value()));

    // Sound v2 migration: cents = dollars * 100 (always >= 0 when dollars >= 0)
    const std::string v2_sound_json = R"({
        "name": "ledger.Wallet",
        "version": "2",
        "fields": [
            {"name": "cents", "type": "i64", "required": true, "min_i64": 0}
        ],
        "migrations": {
            "1": {
                "version": 1,
                "roots": [{
                    "op": "lite3.lens.set",
                    "attrs": {"key": "cents"},
                    "children": {
                        "value": {
                            "op": "core.arith.mul",
                            "children": {
                                "lhs": {"op": "lite3.lens.get", "attrs": {"path": "dollars"}},
                                "rhs": {"op": "core.literal.i64", "attrs": {"value": 100}}
                            }
                        }
                    }
                }]
            }
        }
    })";

    {
        SynthesisRequest req;
        req.profile_name = "dendron.active_type.v1";
        req.payload_json = v2_sound_json;
        req.author_id = "synth-agent";
        req.active_type_registry = &at_reg;

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_TRUE(res.ok);
        ASSERT_EQ(res.status, BundleStatus::Verified);
        const ProofCheckResult* mig = find_check(res.certificate, "migration_soundness:1");
        ASSERT_TRUE(mig != nullptr);
        ASSERT_EQ(mig->status, ProofCheckStatus::Proven);
    }

    // Unsound v2 migration: v2 requires cents >= 100, but v1 allows dollars == 0
    const std::string v2_unsound_json = R"({
        "name": "ledger.Wallet",
        "version": "2",
        "fields": [
            {"name": "cents", "type": "i64", "required": true, "min_i64": 100}
        ],
        "migrations": {
            "1": {
                "version": 1,
                "roots": [{
                    "op": "lite3.lens.set",
                    "attrs": {"key": "cents"},
                    "children": {
                        "value": {
                            "op": "core.arith.mul",
                            "children": {
                                "lhs": {"op": "lite3.lens.get", "attrs": {"path": "dollars"}},
                                "rhs": {"op": "core.literal.i64", "attrs": {"value": 100}}
                            }
                        }
                    }
                }]
            }
        }
    })";

    {
        SynthesisRequest req;
        req.profile_name = "dendron.active_type.v1";
        req.payload_json = v2_unsound_json;
        req.author_id = "synth-agent";
        req.active_type_registry = &at_reg;

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Counterexample);
        const ProofCheckResult* mig = find_check(res.certificate, "migration_soundness:1");
        ASSERT_TRUE(mig != nullptr);
        ASSERT_EQ(mig->status, ProofCheckStatus::Counterexample);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::FormalProof);
        ASSERT_EQ(res.diagnostics[0].code, "Z3Counterexample");

        const auto witness = try_parse_witness_object(res.diagnostics[0].witness_json);
        ASSERT_TRUE(witness.has_value());
        const auto old_ofs = witness->try_get_obj(0, lite3cpp::HashedKey("old"));
        ASSERT_TRUE(old_ofs.has_value());
        const auto old_dollars = witness->try_get_i64(*old_ofs, lite3cpp::HashedKey("dollars"));
        ASSERT_TRUE(old_dollars.has_value());
        ASSERT_EQ(*old_dollars, 0);
    }

    // Unverified declared migration: null active_type_registry or missing source version
    // -> records ProofCheckStatus::Unknown (succeeds with z3_status == Unknown when
    // require_exact_proof == false; fails closed with ProofUnknown when require_exact_proof == true)
    {
        SynthesisProfile strict_at = *reg.find("dendron.active_type.v1");
        strict_at.name = "dendron.active_type.strict_mig.v1";
        strict_at.require_exact_proof = true;
        ASSERT_TRUE(reg.register_profile(strict_at).ok());

        ActiveTypeRegistry empty_at_reg;

        // 4a. Null registry, require_exact_proof == false -> succeeds with z3_status == Unknown
        {
            SynthesisRequest req;
            req.profile_name = "dendron.active_type.v1";
            req.payload_json = v2_sound_json;
            req.author_id = "synth-agent";
            req.active_type_registry = nullptr;

            const SynthesisResult res = pipeline.verify_and_package(req, sealer);
            ASSERT_TRUE(res.ok);
            ASSERT_EQ(res.status, BundleStatus::Verified);
            ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Unknown);
            const ProofCheckResult* mig = find_check(res.certificate, "migration_soundness:1");
            ASSERT_TRUE(mig != nullptr);
            ASSERT_EQ(mig->status, ProofCheckStatus::Unknown);
        }

        // 4b. Null registry, require_exact_proof == true -> fails closed with ProofUnknown
        {
            SynthesisRequest req;
            req.profile_name = "dendron.active_type.strict_mig.v1";
            req.payload_json = v2_sound_json;
            req.author_id = "synth-agent";
            req.active_type_registry = nullptr;

            const SynthesisResult res = pipeline.verify_and_package(req, sealer);
            ASSERT_FALSE(res.ok);
            ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Unknown);
            const ProofCheckResult* mig = find_check(res.certificate, "migration_soundness:1");
            ASSERT_TRUE(mig != nullptr);
            ASSERT_EQ(mig->status, ProofCheckStatus::Unknown);
            ASSERT_FALSE(res.diagnostics.empty());
            ASSERT_EQ(res.diagnostics[0].stage, SynthStage::FormalProof);
            ASSERT_EQ(res.diagnostics[0].code, "ProofUnknown");
        }

        // 4c. Empty registry (missing v1), require_exact_proof == true -> fails closed with ProofUnknown
        {
            SynthesisRequest req;
            req.profile_name = "dendron.active_type.strict_mig.v1";
            req.payload_json = v2_sound_json;
            req.author_id = "synth-agent";
            req.active_type_registry = &empty_at_reg;

            const SynthesisResult res = pipeline.verify_and_package(req, sealer);
            ASSERT_FALSE(res.ok);
            ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Unknown);
            const ProofCheckResult* mig = find_check(res.certificate, "migration_soundness:1");
            ASSERT_TRUE(mig != nullptr);
            ASSERT_EQ(mig->status, ProofCheckStatus::Unknown);
            ASSERT_FALSE(res.diagnostics.empty());
            ASSERT_EQ(res.diagnostics[0].stage, SynthStage::FormalProof);
            ASSERT_EQ(res.diagnostics[0].code, "ProofUnknown");
        }
    }
}

// ============================================================================
// 5. dendron.lens.v1: drop ssn (Proven), forget drop (Counterexample), mask (Proven)
// ============================================================================

TEST(synth_z3_lens_safety_invariants_drop_forget_and_mask) {
    SynthesisRegistry reg;
    register_builtin_profiles(reg);
    attach_builtin_z3_verifiers(reg);
    SynthesisPipeline pipeline(reg);
    auto sealer = make_test_sealer();

    const SafetyInvariantSpec no_ssn_inv{
        "no_ssn_in_output",
        "",
        R"({"roots":[{"op":"core.logic.not","children":{"operand":{"op":"lite3.lens.has","attrs":{"path":"ssn"}}}}]})",
    };

    // 5a. Lens dropping "ssn" -> Proven (Approved)
    {
        const std::string drop_lens = R"({
            "roots": [{
                "op": "core.control.seq",
                "children": [
                    {"op": "lite3.lens.copy_all"},
                    {"op": "lite3.lens.drop", "attrs": {"key": "ssn"}}
                ]
            }]
        })";

        SynthesisRequest req;
        req.profile_name = "dendron.lens.v1";
        req.payload_json = drop_lens;
        req.author_id = "privacy-agent";
        req.safety_invariants = {no_ssn_inv};

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_TRUE(res.ok);
        ASSERT_EQ(res.status, BundleStatus::Approved);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Proven);
        const ProofCheckResult* chk = find_check(res.certificate, "no_ssn_in_output");
        ASSERT_TRUE(chk != nullptr);
        ASSERT_EQ(chk->status, ProofCheckStatus::Proven);
    }

    // 5b. Lens forgetting to drop "ssn" -> Counterexample with concrete parseable JSON witness
    {
        const std::string leaky_lens = R"({
            "roots": [{
                "op": "lite3.lens.copy_all"
            }]
        })";

        SynthesisRequest req;
        req.profile_name = "dendron.lens.v1";
        req.payload_json = leaky_lens;
        req.author_id = "privacy-agent";
        req.safety_invariants = {no_ssn_inv};

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Counterexample);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::FormalProof);
        ASSERT_EQ(res.diagnostics[0].code, "Z3Counterexample");

        const auto witness = try_parse_witness_object(res.diagnostics[0].witness_json);
        ASSERT_TRUE(witness.has_value());
        const auto in_ofs = witness->try_get_obj(0, lite3cpp::HashedKey("in"));
        const auto out_ofs = witness->try_get_obj(0, lite3cpp::HashedKey("out"));
        ASSERT_TRUE(in_ofs.has_value());
        ASSERT_TRUE(out_ofs.has_value());
        ASSERT_NE(witness->get_type_noexcept(*in_ofs, lite3cpp::HashedKey("ssn")),
                  lite3cpp::Type::Invalid);
        ASSERT_NE(witness->get_type_noexcept(*out_ofs, lite3cpp::HashedKey("ssn")),
                  lite3cpp::Type::Invalid);
    }

    // 5c. Lens masking "ssn" -> has("ssn") && get("ssn") == "***" Proven (under pre: has("ssn"))
    //     and unconditional (!has("ssn") || get("ssn") == "***") Proven
    {
        const std::string mask_lens = R"({
            "roots": [{
                "op": "core.control.seq",
                "children": [
                    {"op": "lite3.lens.copy_all"},
                    {
                        "op": "lite3.lens.mask",
                        "attrs": {"key": "ssn"},
                        "children": {
                            "replacement": {"op": "core.literal.str", "attrs": {"value": "***"}}
                        }
                    }
                ]
            }]
        })";

        const SafetyInvariantSpec masked_when_present{
            "ssn_masked_when_present",
            R"({"roots":[{"op":"lite3.lens.has","attrs":{"path":"ssn"}}]})",
            R"({"roots":[{"op":"core.logic.all_of","children":[{"op":"lite3.lens.has","attrs":{"path":"ssn"}},{"op":"core.cmp.eq","children":{"lhs":{"op":"lite3.lens.get","attrs":{"path":"ssn"}},"rhs":{"op":"core.literal.str","attrs":{"value":"***"}}}}]}]})",
        };
        const SafetyInvariantSpec never_raw_ssn{
            "ssn_never_unmasked",
            "",
            R"({"roots":[{"op":"core.logic.any_of","children":[{"op":"core.logic.not","children":{"operand":{"op":"lite3.lens.has","attrs":{"path":"ssn"}}}},{"op":"core.cmp.eq","children":{"lhs":{"op":"lite3.lens.get","attrs":{"path":"ssn"}},"rhs":{"op":"core.literal.str","attrs":{"value":"***"}}}}]}]})",
        };

        SynthesisRequest req;
        req.profile_name = "dendron.lens.v1";
        req.payload_json = mask_lens;
        req.author_id = "privacy-agent";
        req.safety_invariants = {masked_when_present, never_raw_ssn};

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_TRUE(res.ok);
        ASSERT_EQ(res.status, BundleStatus::Approved);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Proven);
        const ProofCheckResult* c1 = find_check(res.certificate, "ssn_masked_when_present");
        const ProofCheckResult* c2 = find_check(res.certificate, "ssn_never_unmasked");
        ASSERT_TRUE(c1 != nullptr);
        ASSERT_TRUE(c2 != nullptr);
        ASSERT_EQ(c1->status, ProofCheckStatus::Proven);
        ASSERT_EQ(c2->status, ProofCheckStatus::Proven);
    }
}

// ============================================================================
// 6. dendron.predicate.v1: dead filter, guarded/unguarded clearance, target ActiveType
// ============================================================================

TEST(synth_z3_predicate_satisfiable_and_safety_invariants) {
    SynthesisRegistry reg;
    register_builtin_profiles(reg);
    attach_builtin_z3_verifiers(reg);
    SynthesisPipeline pipeline(reg);
    auto sealer = make_test_sealer();

    // 6a. Dead contradictory predicate (x > 5 && x < 2) -> fails predicate_satisfiable
    {
        const std::string dead_pred = R"({
            "roots": [{
                "op": "core.logic.all_of",
                "children": [
                    {
                        "op": "core.cmp.gt",
                        "children": {
                            "lhs": {"op": "lite3.lens.get", "attrs": {"path": "x"}},
                            "rhs": {"op": "core.literal.i64", "attrs": {"value": 5}}
                        }
                    },
                    {
                        "op": "core.cmp.lt",
                        "children": {
                            "lhs": {"op": "lite3.lens.get", "attrs": {"path": "x"}},
                            "rhs": {"op": "core.literal.i64", "attrs": {"value": 2}}
                        }
                    }
                ]
            }]
        })";

        SynthesisRequest req;
        req.profile_name = "dendron.predicate.v1";
        req.payload_json = dead_pred;
        req.author_id = "filter-agent";

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Counterexample);
        const ProofCheckResult* sat = find_check(res.certificate, "predicate_satisfiable");
        ASSERT_TRUE(sat != nullptr);
        ASSERT_EQ(sat->status, ProofCheckStatus::Counterexample);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::FormalProof);
        ASSERT_EQ(res.diagnostics[0].code, "Z3Counterexample");
        ASSERT_TRUE(try_parse_witness_object(res.diagnostics[0].witness_json).has_value());
    }

    const SafetyInvariantSpec clearance_inv{
        "min_clearance_3",
        "",
        R"({"roots":[{"op":"core.cmp.gte","children":{"lhs":{"op":"lite3.lens.get","attrs":{"path":"clearance"}},"rhs":{"op":"core.literal.i64","attrs":{"value":3}}}}]})",
    };

    // 6b. Guarded predicate (role == "analyst" && clearance >= 3) -> Proven (Approved)
    {
        const std::string guarded_pred = R"({
            "roots": [{
                "op": "core.logic.all_of",
                "children": [
                    {
                        "op": "core.cmp.eq",
                        "children": {
                            "lhs": {"op": "lite3.lens.get", "attrs": {"path": "role"}},
                            "rhs": {"op": "core.literal.str", "attrs": {"value": "analyst"}}
                        }
                    },
                    {
                        "op": "core.cmp.gte",
                        "children": {
                            "lhs": {"op": "lite3.lens.get", "attrs": {"path": "clearance"}},
                            "rhs": {"op": "core.literal.i64", "attrs": {"value": 3}}
                        }
                    }
                ]
            }]
        })";

        SynthesisRequest req;
        req.profile_name = "dendron.predicate.v1";
        req.payload_json = guarded_pred;
        req.author_id = "filter-agent";
        req.safety_invariants = {clearance_inv};

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_TRUE(res.ok);
        ASSERT_EQ(res.status, BundleStatus::Approved);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Proven);
        const ProofCheckResult* sat = find_check(res.certificate, "predicate_satisfiable");
        const ProofCheckResult* clr = find_check(res.certificate, "min_clearance_3");
        ASSERT_TRUE(sat != nullptr);
        ASSERT_TRUE(clr != nullptr);
        ASSERT_EQ(sat->status, ProofCheckStatus::Proven);
        ASSERT_EQ(clr->status, ProofCheckStatus::Proven);
    }

    // 6c. Unguarded predicate (role == "analyst") -> Counterexample with concrete clearance < 3
    {
        const std::string unguarded_pred = R"({
            "roots": [{
                "op": "core.cmp.eq",
                "children": {
                    "lhs": {"op": "lite3.lens.get", "attrs": {"path": "role"}},
                    "rhs": {"op": "core.literal.str", "attrs": {"value": "analyst"}}
                }
            }]
        })";

        SynthesisRequest req;
        req.profile_name = "dendron.predicate.v1";
        req.payload_json = unguarded_pred;
        req.author_id = "filter-agent";
        req.safety_invariants = {clearance_inv};

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Counterexample);
        const ProofCheckResult* clr = find_check(res.certificate, "min_clearance_3");
        ASSERT_TRUE(clr != nullptr);
        ASSERT_EQ(clr->status, ProofCheckStatus::Counterexample);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::FormalProof);
        ASSERT_EQ(res.diagnostics[0].code, "Z3Counterexample");

        const auto witness = try_parse_witness_object(res.diagnostics[0].witness_json);
        ASSERT_TRUE(witness.has_value());
        const auto in_ofs = witness->try_get_obj(0, lite3cpp::HashedKey("in"));
        ASSERT_TRUE(in_ofs.has_value());
        const auto clr_val = witness->try_get_i64(*in_ofs, lite3cpp::HashedKey("clearance"));
        ASSERT_TRUE(clr_val.has_value());
        ASSERT_TRUE(*clr_val < 3);
    }

    // 6d. Predicate using lite3.active.prop against target_active_type
    {
        const std::string target_at_json = R"({
            "name": "sec.Subject",
            "version": "1",
            "fields": [
                {"name": "clearance", "type": "i64", "required": true, "min_i64": 0, "max_i64": 5}
            ],
            "properties": {
                "is_high_clearance": {
                    "version": 1,
                    "roots": [{
                        "op": "core.cmp.gte",
                        "children": {
                            "lhs": {"op": "lite3.lens.get", "attrs": {"path": "clearance"}},
                            "rhs": {"op": "core.literal.i64", "attrs": {"value": 4}}
                        }
                    }]
                }
            }
        })";
        auto at_res = ActiveType::compile_json(target_at_json);
        ASSERT_TRUE(at_res.ok());

        const std::string prop_pred = R"({
            "roots": [{"op": "lite3.active.prop", "attrs": {"name": "is_high_clearance"}}]
        })";

        SynthesisRequest req;
        req.profile_name = "dendron.predicate.v1";
        req.payload_json = prop_pred;
        req.author_id = "filter-agent";
        req.target_active_type = at_res.value().get();
        req.safety_invariants = {clearance_inv};

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_TRUE(res.ok);
        ASSERT_EQ(res.status, BundleStatus::Approved);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Proven);
    }
}

// ============================================================================
// 7. Unmodeled loop (core.control.for_each) with require_exact_proof -> Unknown / ProofUnknown
// ============================================================================

TEST(synth_z3_unmodeled_loop_fails_closed_unknown) {
    SynthesisRegistry reg;
    register_builtin_profiles(reg);
    attach_builtin_z3_verifiers(reg);

    SynthesisProfile strict_lens = *reg.find("dendron.lens.v1");
    strict_lens.name = "dendron.lens.strict_z3.v1";
    strict_lens.require_exact_proof = true;
    ASSERT_TRUE(reg.register_profile(strict_lens).ok());

    SynthesisPipeline pipeline(reg);
    auto sealer = make_test_sealer();

    const std::string loop_lens = R"({
        "roots": [{
            "op": "core.control.seq",
            "children": [
                {"op": "lite3.lens.copy_all"},
                {"op": "lite3.lens.drop", "attrs": {"key": "ssn"}},
                {
                    "op": "core.control.for_each",
                    "attrs": {"var": "item"},
                    "children": {
                        "iterable": {"op": "core.literal.list", "attrs": {"value": [1, 2, 3]}},
                        "body": {
                            "op": "lite3.lens.set",
                            "attrs": {"key": "last"},
                            "children": {
                                "value": {"op": "core.control.var", "attrs": {"name": "item"}}
                            }
                        }
                    }
                }
            ]
        }]
    })";

    // 7a. With safety invariant that would trivially look true if loop were ignored -> MUST be Unknown
    {
        SynthesisRequest req;
        req.profile_name = "dendron.lens.strict_z3.v1";
        req.payload_json = loop_lens;
        req.author_id = "loop-agent";
        req.safety_invariants = {
            SafetyInvariantSpec{
                "no_ssn_in_output",
                "",
                R"({"roots":[{"op":"core.logic.not","children":{"operand":{"op":"lite3.lens.has","attrs":{"path":"ssn"}}}}]})",
            },
        };

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Unknown);
        const ProofCheckResult* chk = find_check(res.certificate, "no_ssn_in_output");
        ASSERT_TRUE(chk != nullptr);
        ASSERT_EQ(chk->status, ProofCheckStatus::Unknown);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::FormalProof);
        ASSERT_EQ(res.diagnostics[0].code, "ProofUnknown");
    }

    // 7b. Even without caller safety invariants, require_exact_proof catches unmodeled loop -> Unknown
    {
        SynthesisRequest req;
        req.profile_name = "dendron.lens.strict_z3.v1";
        req.payload_json = loop_lens;
        req.author_id = "loop-agent";

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Unknown);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::FormalProof);
        ASSERT_EQ(res.diagnostics[0].code, "ProofUnknown");
    }
}

// ============================================================================
// 8. Extended Edge Cases: lens control flow (if/let/rename/copy_all_except/old_get),
//    predicate $result + ctx_get, ActiveType failing safety invariant, null fail-closed
// ============================================================================

TEST(synth_z3_extended_lens_predicate_and_active_type_edge_cases) {
    SynthesisRegistry reg;
    register_builtin_profiles(reg);
    attach_builtin_z3_verifiers(reg);
    SynthesisPipeline pipeline(reg);
    auto sealer = make_test_sealer();

    // 8a. Lens with copy_all_except, rename, let, if, ctx_get, and old_get safety invariants
    {
        const std::string rich_lens = R"({
            "roots": [{
                "op": "core.control.seq",
                "children": [
                    {"op": "lite3.lens.copy_all_except", "attrs": {"keys": ["secret"]}},
                    {"op": "lite3.lens.rename", "attrs": {"from": "uid", "to": "user_id"}},
                    {
                        "op": "core.control.let",
                        "attrs": {"name": "amt"},
                        "children": {
                            "init": {"op": "lite3.lens.get", "attrs": {"path": "amount"}}
                        }
                    },
                    {
                        "op": "core.control.if",
                        "children": {
                            "cond": {
                                "op": "core.cmp.eq",
                                "children": {
                                    "lhs": {"op": "lite3.lens.ctx_get", "attrs": {"path": "tier"}},
                                    "rhs": {"op": "core.literal.str", "attrs": {"value": "vip"}}
                                }
                            },
                            "then": {
                                "op": "lite3.lens.set",
                                "attrs": {"key": "fee"},
                                "children": {"value": {"op": "core.literal.i64", "attrs": {"value": 0}}}
                            },
                            "else": {
                                "op": "lite3.lens.set",
                                "attrs": {"key": "fee"},
                                "children": {"value": {"op": "core.control.var", "attrs": {"name": "amt"}}}
                            }
                        }
                    }
                ]
            }]
        })";

        SynthesisRequest req;
        req.profile_name = "dendron.lens.v1";
        req.payload_json = rich_lens;
        req.author_id = "lens-agent";
        req.safety_invariants = {
            SafetyInvariantSpec{
                "no_secret_or_old_uid",
                "",
                R"({"roots":[{"op":"core.logic.all_of","children":[{"op":"core.logic.not","children":{"operand":{"op":"lite3.lens.has","attrs":{"path":"secret"}}}},{"op":"core.logic.not","children":{"operand":{"op":"lite3.lens.has","attrs":{"path":"uid"}}}}]}]})",
            },
            SafetyInvariantSpec{
                "uid_preserved_as_user_id",
                R"({"roots":[{"op":"lite3.lens.has","attrs":{"path":"uid"}}]})",
                R"({"roots":[{"op":"core.logic.all_of","children":[{"op":"lite3.lens.has","attrs":{"path":"user_id"}},{"op":"core.cmp.eq","children":{"lhs":{"op":"lite3.lens.get","attrs":{"path":"user_id"}},"rhs":{"op":"lite3.active.old_get","attrs":{"path":"uid"}}}}]}]})",
            },
            SafetyInvariantSpec{
                "fee_bounded_by_amount",
                R"({"roots":[{"op":"core.cmp.gte","children":{"lhs":{"op":"lite3.lens.get","attrs":{"path":"amount"}},"rhs":{"op":"core.literal.i64","attrs":{"value":0}}}}]})",
                R"({"roots":[{"op":"core.logic.all_of","children":[{"op":"core.cmp.gte","children":{"lhs":{"op":"lite3.lens.get","attrs":{"path":"fee"}},"rhs":{"op":"core.literal.i64","attrs":{"value":0}}}},{"op":"core.cmp.lte","children":{"lhs":{"op":"lite3.lens.get","attrs":{"path":"fee"}},"rhs":{"op":"lite3.active.old_get","attrs":{"path":"amount"}}}}]}]})",
            },
        };

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_TRUE(res.ok);
        ASSERT_EQ(res.status, BundleStatus::Approved);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Proven);
    }

    // 8b. Predicate safety invariant using explicit core.control.var("$result")
    {
        const std::string pred = R"({
            "roots": [{
                "op": "core.cmp.gte",
                "children": {
                    "lhs": {"op": "lite3.lens.get", "attrs": {"path": "clearance"}},
                    "rhs": {"op": "core.literal.i64", "attrs": {"value": 3}}
                }
            }]
        })";

        SynthesisRequest req;
        req.profile_name = "dendron.predicate.v1";
        req.payload_json = pred;
        req.author_id = "filter-agent";
        req.safety_invariants = {
            SafetyInvariantSpec{
                "low_clearance_denied",
                R"({"roots":[{"op":"core.cmp.lt","children":{"lhs":{"op":"lite3.lens.get","attrs":{"path":"clearance"}},"rhs":{"op":"core.literal.i64","attrs":{"value":3}}}}]})",
                R"({"roots":[{"op":"core.logic.not","children":{"operand":{"op":"core.control.var","attrs":{"name":"$result"}}}}]})",
            },
        };

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_TRUE(res.ok);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Proven);
    }

    // 8c. ActiveType failing caller SafetyInvariantSpec -> Counterexample with valid JSON witness
    {
        const std::string at_json = R"({
            "name": "risk.Score",
            "version": "1",
            "fields": [
                {"name": "score", "type": "f64", "required": true, "min_f64": 0.0, "max_f64": 10.0}
            ]
        })";

        SynthesisRequest req;
        req.profile_name = "dendron.active_type.v1";
        req.payload_json = at_json;
        req.author_id = "risk-agent";
        req.safety_invariants = {
            SafetyInvariantSpec{
                "score_must_exceed_5",
                "",
                R"({"roots":[{"op":"core.cmp.gt","children":{"lhs":{"op":"lite3.lens.get","attrs":{"path":"score"}},"rhs":{"op":"core.literal.f64","attrs":{"value":5.0}}}}]})",
            },
        };

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Counterexample);
        const ProofCheckResult* chk = find_check(res.certificate, "score_must_exceed_5");
        ASSERT_TRUE(chk != nullptr);
        ASSERT_EQ(chk->status, ProofCheckStatus::Counterexample);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].code, "Z3Counterexample");
        const auto witness = try_parse_witness_object(res.diagnostics[0].witness_json);
        ASSERT_TRUE(witness.has_value());
        const auto self_ofs = witness->try_get_obj(0, lite3cpp::HashedKey("self"));
        ASSERT_TRUE(self_ofs.has_value());
        const auto score_val = witness->try_get_f64(*self_ofs, lite3cpp::HashedKey("score"));
        ASSERT_TRUE(score_val.has_value());
        ASSERT_TRUE(*score_val >= 0.0 && *score_val <= 5.0);
    }

    // 8d. Predicate with core.literal.null + require_exact_proof -> fail-closed Unknown
    {
        SynthesisProfile strict_pred = *reg.find("dendron.predicate.v1");
        strict_pred.name = "dendron.predicate.strict_z3.v1";
        strict_pred.require_exact_proof = true;
        strict_pred.formal_verifier = make_predicate_z3_hook(false);
        ASSERT_TRUE(reg.register_profile(strict_pred).ok());

        const std::string null_pred = R"({
            "roots": [{
                "op": "core.cmp.eq",
                "children": {
                    "lhs": {"op": "lite3.lens.get", "attrs": {"path": "x"}},
                    "rhs": {"op": "core.literal.null"}
                }
            }]
        })";

        SynthesisRequest req;
        req.profile_name = "dendron.predicate.strict_z3.v1";
        req.payload_json = null_pred;
        req.author_id = "null-agent";

        const SynthesisResult res = pipeline.verify_and_package(req, sealer);
        ASSERT_FALSE(res.ok);
        ASSERT_EQ(res.certificate.z3_status, ProofCheckStatus::Unknown);
        ASSERT_FALSE(res.diagnostics.empty());
        ASSERT_EQ(res.diagnostics[0].stage, SynthStage::FormalProof);
        ASSERT_EQ(res.diagnostics[0].code, "ProofUnknown");
    }
}
