#include "dendron/synth.hpp"

#include "dendron/bytecode.hpp"
#include "dendron/pass.hpp"

#include "exception.hpp"
#include "json.hpp"
#include "node.hpp"

#include <algorithm>
#include <cinttypes>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace dendron::synth {

namespace {

using lite3cpp::Buffer;
using lite3cpp::BufferView;
using lite3cpp::HashedKey;
using lite3cpp::Type;

inline constexpr HashedKey kKeyVersion("version");
inline constexpr HashedKey kKeySchemaFingerprint("schema_fingerprint");
inline constexpr HashedKey kKeyDialects("dialects");
inline constexpr HashedKey kKeyBundleId("bundle_id");
inline constexpr HashedKey kKeyWrappedVal("v");
inline constexpr uint32_t kMaxJsonEqDepth = 64;

struct OwnedBytecodeProgram {
    std::shared_ptr<const ExecutionEngine> engine;
    std::shared_ptr<const BytecodeProgram> program;
};

Diagnostic make_error(ErrorCode code,
                      std::string message,
                      NodeId node_id = kInvalidNode,
                      SourceSpan span = {}) {
    Diagnostic d;
    d.severity = Severity::Error;
    d.code = code;
    d.message = std::move(message);
    d.node_id = node_id;
    d.span = std::move(span);
    return d;
}

RepairDiagnostic make_repair_diag(SynthStage stage,
                                  ErrorCode error_code,
                                  std::string code,
                                  std::string json_path,
                                  std::string message,
                                  std::string expected = {},
                                  std::string actual = {},
                                  std::string witness_json = {}) {
    RepairDiagnostic rd;
    rd.stage = stage;
    rd.error_code = error_code;
    rd.code = std::move(code);
    rd.json_path = std::move(json_path);
    rd.message = std::move(message);
    rd.expected = std::move(expected);
    rd.actual = std::move(actual);
    rd.witness_json = std::move(witness_json);
    return rd;
}

bool is_valid_object_view(BufferView view) noexcept {
    if (view.empty() || view.size() < lite3cpp::config::node_size) {
        return false;
    }
    const auto* root_packed =
        reinterpret_cast<const lite3cpp::PackedNodeLayout*>(view.data());
    return lite3cpp::NodeView(root_packed).type() == Type::Object;
}

std::string format_fingerprint_hex(uint64_t fp) {
    char buf[20];
    std::snprintf(buf, sizeof(buf), "0x%016" PRIx64, fp);
    return std::string(buf);
}

SourceSpan span_for_node(const AstModule& mod, NodeId id) {
    if (id < mod.nodes.size()) {
        const Node& n = mod.nodes[id];
        if (n.span_idx != kInvalidSpan && n.span_idx < mod.spans.size()) {
            return mod.spans[n.span_idx];
        }
    }
    return SourceSpan{};
}

std::string_view category_name(NodeCategory cat) noexcept {
    return cat == NodeCategory::Expr ? "expr" : "stmt";
}

// ============================================================================
// Canonical RFC 8259 JSON Equality via Lite3 AST Comparison
// ============================================================================

bool numeric_i64_f64_equal(int64_t i, double f) noexcept {
    if (!std::isfinite(f) || std::trunc(f) != f) {
        return false;
    }
    if (f < -9223372036854775808.0 || f >= 9223372036854775808.0) {
        return false;
    }
    return static_cast<int64_t>(f) == i;
}

bool lite3_objects_equal(BufferView a, size_t a_ofs, BufferView b, size_t b_ofs, uint32_t depth);
bool lite3_arrays_equal(BufferView a, size_t a_ofs, BufferView b, size_t b_ofs, uint32_t depth);

bool lite3_field_equal(BufferView a,
                       size_t a_obj_ofs,
                       Type a_type,
                       BufferView b,
                       size_t b_obj_ofs,
                       Type b_type,
                       const HashedKey& hk,
                       uint32_t depth) {
    if (depth > kMaxJsonEqDepth) {
        return false;
    }
    if (a_type == Type::Int64 && b_type == Type::Float64) {
        const auto av = a.try_get_i64(a_obj_ofs, hk);
        const auto bv = b.try_get_f64(b_obj_ofs, hk);
        return av.has_value() && bv.has_value() && numeric_i64_f64_equal(*av, *bv);
    }
    if (a_type == Type::Float64 && b_type == Type::Int64) {
        const auto av = a.try_get_f64(a_obj_ofs, hk);
        const auto bv = b.try_get_i64(b_obj_ofs, hk);
        return av.has_value() && bv.has_value() && numeric_i64_f64_equal(*bv, *av);
    }
    if (a_type != b_type) {
        return false;
    }
    switch (a_type) {
        case Type::Null:
            return true;
        case Type::Bool: {
            const auto av = a.try_get_bool(a_obj_ofs, hk);
            const auto bv = b.try_get_bool(b_obj_ofs, hk);
            return av.has_value() && bv.has_value() && *av == *bv;
        }
        case Type::Int64: {
            const auto av = a.try_get_i64(a_obj_ofs, hk);
            const auto bv = b.try_get_i64(b_obj_ofs, hk);
            return av.has_value() && bv.has_value() && *av == *bv;
        }
        case Type::Float64: {
            const auto av = a.try_get_f64(a_obj_ofs, hk);
            const auto bv = b.try_get_f64(b_obj_ofs, hk);
            return av.has_value() && bv.has_value() && *av == *bv;
        }
        case Type::String: {
            const auto av = a.try_get_str(a_obj_ofs, hk);
            const auto bv = b.try_get_str(b_obj_ofs, hk);
            return av.has_value() && bv.has_value() && *av == *bv;
        }
        case Type::Bytes: {
            const auto av = a.try_get_bytes(a_obj_ofs, hk);
            const auto bv = b.try_get_bytes(b_obj_ofs, hk);
            if (!av.has_value() || !bv.has_value() || av->size() != bv->size()) {
                return false;
            }
            return std::equal(av->begin(), av->end(), bv->begin());
        }
        case Type::Object: {
            const auto a_sub = a.try_get_obj(a_obj_ofs, hk);
            const auto b_sub = b.try_get_obj(b_obj_ofs, hk);
            return a_sub.has_value() && b_sub.has_value() &&
                   lite3_objects_equal(a, *a_sub, b, *b_sub, depth + 1);
        }
        case Type::Array: {
            const auto a_sub = a.try_get_arr(a_obj_ofs, hk);
            const auto b_sub = b.try_get_arr(b_obj_ofs, hk);
            return a_sub.has_value() && b_sub.has_value() &&
                   lite3_arrays_equal(a, *a_sub, b, *b_sub, depth + 1);
        }
        default:
            return false;
    }
}

bool lite3_objects_equal(BufferView a, size_t a_ofs, BufferView b, size_t b_ofs, uint32_t depth) {
    if (depth > kMaxJsonEqDepth) {
        return false;
    }
    size_t count_a = 0;
    for (auto it = a.begin(a_ofs); it != a.end(a_ofs); ++it) {
        ++count_a;
        const HashedKey hk(it->key);
        const Type b_type = b.get_type_noexcept(b_ofs, hk);
        if (b_type == Type::Invalid) {
            return false;
        }
        if (!lite3_field_equal(a, a_ofs, it->value_type, b, b_ofs, b_type, hk, depth + 1)) {
            return false;
        }
    }
    size_t count_b = 0;
    for (auto it = b.begin(b_ofs); it != b.end(b_ofs); ++it) {
        ++count_b;
    }
    return count_a == count_b;
}

bool lite3_arrays_equal(BufferView a, size_t a_ofs, BufferView b, size_t b_ofs, uint32_t depth) {
    if (depth > kMaxJsonEqDepth) {
        return false;
    }
    const uint32_t n = a.arr_size(a_ofs);
    if (n != b.arr_size(b_ofs)) {
        return false;
    }
    for (uint32_t i = 0; i < n; ++i) {
        const Type ta = a.arr_get_type(a_ofs, i);
        const Type tb = b.arr_get_type(b_ofs, i);
        if (ta == Type::Int64 && tb == Type::Float64) {
            const auto av = a.arr_try_get_i64(a_ofs, i);
            const auto bv = b.arr_try_get_f64(b_ofs, i);
            if (!av.has_value() || !bv.has_value() || !numeric_i64_f64_equal(*av, *bv)) {
                return false;
            }
            continue;
        }
        if (ta == Type::Float64 && tb == Type::Int64) {
            const auto av = a.arr_try_get_f64(a_ofs, i);
            const auto bv = b.arr_try_get_i64(b_ofs, i);
            if (!av.has_value() || !bv.has_value() || !numeric_i64_f64_equal(*bv, *av)) {
                return false;
            }
            continue;
        }
        if (ta != tb) {
            return false;
        }
        switch (ta) {
            case Type::Null:
                break;
            case Type::Bool: {
                const auto av = a.arr_try_get_bool(a_ofs, i);
                const auto bv = b.arr_try_get_bool(b_ofs, i);
                if (!av || !bv || *av != *bv) return false;
                break;
            }
            case Type::Int64: {
                const auto av = a.arr_try_get_i64(a_ofs, i);
                const auto bv = b.arr_try_get_i64(b_ofs, i);
                if (!av || !bv || *av != *bv) return false;
                break;
            }
            case Type::Float64: {
                const auto av = a.arr_try_get_f64(a_ofs, i);
                const auto bv = b.arr_try_get_f64(b_ofs, i);
                if (!av || !bv || *av != *bv) return false;
                break;
            }
            case Type::String: {
                const auto av = a.arr_try_get_str(a_ofs, i);
                const auto bv = b.arr_try_get_str(b_ofs, i);
                if (!av || !bv || *av != *bv) return false;
                break;
            }
            case Type::Bytes: {
                const auto av = a.arr_try_get_bytes(a_ofs, i);
                const auto bv = b.arr_try_get_bytes(b_ofs, i);
                if (!av || !bv || av->size() != bv->size() ||
                    !std::equal(av->begin(), av->end(), bv->begin())) {
                    return false;
                }
                break;
            }
            case Type::Object: {
                const auto a_sub = a.arr_try_get_obj(a_ofs, i);
                const auto b_sub = b.arr_try_get_obj(b_ofs, i);
                if (!a_sub || !b_sub || !lite3_objects_equal(a, *a_sub, b, *b_sub, depth + 1)) {
                    return false;
                }
                break;
            }
            case Type::Array: {
                const auto a_sub = a.arr_try_get_arr(a_ofs, i);
                const auto b_sub = b.arr_try_get_arr(b_ofs, i);
                if (!a_sub || !b_sub || !lite3_arrays_equal(a, *a_sub, b, *b_sub, depth + 1)) {
                    return false;
                }
                break;
            }
            default:
                return false;
        }
    }
    return true;
}

bool canonical_json_equal(std::string_view actual_json, std::string_view expected_json) {
    try {
        std::string wa;
        wa.reserve(actual_json.size() + 8);
        wa.append("{\"v\":");
        wa.append(actual_json);
        wa.push_back('}');

        std::string wb;
        wb.reserve(expected_json.size() + 8);
        wb.append("{\"v\":");
        wb.append(expected_json);
        wb.push_back('}');

        const Buffer ba = lite3cpp::lite3_json::from_json_string(wa);
        const Buffer bb = lite3cpp::lite3_json::from_json_string(wb);
        const Type ta = ba.get_type_noexcept(0, kKeyWrappedVal);
        const Type tb = bb.get_type_noexcept(0, kKeyWrappedVal);
        if (ta == Type::Invalid || tb == Type::Invalid) {
            return false;
        }
        return lite3_field_equal(ba.view(), 0, ta, bb.view(), 0, tb, kKeyWrappedVal, 0);
    } catch (...) {
        return actual_json == expected_json;
    }
}

// ============================================================================
// AST Policy, Property Checking, Optimization & Bytecode Compilation Helpers
// ============================================================================

std::unordered_set<OpId> build_allowed_op_ids(const SynthesisProfile& profile,
                                              const ActiveType* target_active_type) {
    const auto ops = effective_ops(profile, target_active_type);
    std::unordered_set<OpId> ids;
    ids.reserve(ops.size());
    for (const OpDef* op : ops) {
        ids.insert(op->id);
    }
    return ids;
}

std::unordered_map<std::string, std::shared_ptr<const AstModule>> build_prop_map(
    const ActiveType& type) {
    std::unordered_map<std::string, std::shared_ptr<const AstModule>> out;
    const auto& props = type.flattened_def().properties;
    out.reserve(props.size());
    for (const auto& [name, mod] : props) {
        out.emplace(name, mod);
    }
    return out;
}

std::vector<Diagnostic> check_ast_ops_and_props(const AstModule& mod,
                                                const SynthesisProfile& profile,
                                                const ActiveType* target_active_type,
                                                bool check_target_active_props) {
    std::vector<Diagnostic> diags;
    const Schema& schema = *profile.schema;
    const auto allowed_ids = build_allowed_op_ids(profile, target_active_type);

    const std::optional<OpId> op_prop = schema.find_op("lite3.active.prop");
    const std::optional<OpId> op_old_prop = schema.find_op("lite3.active.old_prop");
    const std::optional<OpId> op_new_prop = schema.find_op("lite3.active.new_prop");

    std::unordered_set<std::string_view> declared_props;
    if (check_target_active_props && target_active_type != nullptr) {
        const auto& props = target_active_type->flattened_def().properties;
        declared_props.reserve(props.size());
        for (const auto& [pname, _] : props) {
            declared_props.insert(pname);
        }
    }

    for (NodeId nid = 0; nid < static_cast<NodeId>(mod.nodes.size()); ++nid) {
        const Node& node = mod.nodes[nid];
        if (node.op >= schema.op_count()) {
            diags.push_back(make_error(ErrorCode::UnknownOp,
                                       "Unknown OpId " + std::to_string(node.op),
                                       nid,
                                       span_for_node(mod, nid)));
            continue;
        }
        const OpDef& op_def = schema.op_def(node.op);
        if (!allowed_ids.count(node.op)) {
            diags.push_back(make_error(ErrorCode::UnknownOp,
                                       "Disallowed op '" + op_def.name +
                                           "' is not permitted by profile '" + profile.name + "'",
                                       nid,
                                       span_for_node(mod, nid)));
            continue;
        }

        if (check_target_active_props && target_active_type != nullptr &&
            ((op_prop && node.op == *op_prop) || (op_old_prop && node.op == *op_old_prop) ||
             (op_new_prop && node.op == *op_new_prop))) {
            const AttrEntry* name_attr = NodeView(&mod, nid).find_attr("name");
            if (name_attr != nullptr && name_attr->value.type_id() == kTypeString) {
                const std::string_view pname = name_attr->value.as_string_view();
                if (!declared_props.count(pname)) {
                    diags.push_back(make_error(
                        ErrorCode::DomainValidationFailed,
                        "Unknown active property '" + std::string(pname) +
                            "' on target ActiveType '" + target_active_type->qualified_name() + "'",
                        nid,
                        span_for_node(mod, nid)));
                }
            }
        }
    }

    return diags;
}

Result<std::shared_ptr<const BytecodeProgram>> compile_ast_to_owned_program(
    const AstModule& validated_mod,
    const Schema& schema,
    const ValidationLimits& validation_limits,
    uint32_t max_bytecode_ops,
    const ActiveType* target_active_type,
    TypeId expected_root_type = kTypeAny) {
    std::optional<AstModule> inlined_storage;
    const AstModule* pass_input = &validated_mod;

    if (target_active_type != nullptr) {
        const auto prop_map = build_prop_map(*target_active_type);
        auto inlined = inline_active_properties(validated_mod, schema, prop_map);
        if (!inlined.ok()) {
            return Result<std::shared_ptr<const BytecodeProgram>>::failure(inlined.diagnostics());
        }
        inlined_storage.emplace(std::move(inlined.value()));
        pass_input = &(*inlined_storage);
    }

    PassManager pm;
    pm.add_transform(&constant_fold);
    pm.add_transform(&normalize_in_sets);
    pm.enable_bind_locals(true);
    auto opt_res = pm.run(*pass_input, schema, validation_limits);
    if (!opt_res.ok()) {
        return Result<std::shared_ptr<const BytecodeProgram>>::failure(opt_res.diagnostics());
    }
    auto opt_mod = std::move(opt_res.value());

    if (opt_mod->roots.empty()) {
        return Result<std::shared_ptr<const BytecodeProgram>>::failure(
            make_error(ErrorCode::InvalidNodeId, "AST module has no roots to compile"));
    }

    if (expected_root_type != kTypeAny) {
        std::vector<Diagnostic> root_type_diags;
        for (size_t i = 0; i < opt_mod->roots.size(); ++i) {
            const NodeId rid = opt_mod->roots[i];
            if (rid >= opt_mod->nodes.size()) {
                continue;
            }
            const TypeId actual_type = opt_mod->nodes[rid].resolved_type;
            if (!Validator::is_type_compatible(actual_type, expected_root_type)) {
                root_type_diags.push_back(make_error(
                    ErrorCode::TypeMismatch,
                    "Root " + std::to_string(i) + " type mismatch after property inlining: expected " +
                        std::string(schema.type_name(expected_root_type)) + ", got " +
                        std::string(schema.type_name(actual_type)),
                    rid,
                    span_for_node(*opt_mod, rid)));
            }
        }
        if (!root_type_diags.empty()) {
            return Result<std::shared_ptr<const BytecodeProgram>>::failure(
                std::move(root_type_diags));
        }
    }

    auto engine = std::make_shared<ExecutionEngine>(schema);
    bind_lite3_active_handlers(*engine, schema);

    uint64_t total_ops = 0;
    std::shared_ptr<const BytecodeProgram> first_prog;
    for (size_t i = 0; i < opt_mod->roots.size(); ++i) {
        auto prog_res = compile_bytecode(opt_mod, opt_mod->roots[i], schema, *engine);
        if (!prog_res.ok()) {
            return Result<std::shared_ptr<const BytecodeProgram>>::failure(prog_res.diagnostics());
        }
        total_ops += prog_res.value()->code.size();
        if (total_ops > max_bytecode_ops) {
            return Result<std::shared_ptr<const BytecodeProgram>>::failure(make_error(
                ErrorCode::NodeLimitExceeded,
                "Compiled bytecode size (" + std::to_string(total_ops) +
                    ") exceeds max_bytecode_ops (" + std::to_string(max_bytecode_ops) + ")"));
        }
        if (i == 0) {
            first_prog = std::move(prog_res.value());
        }
    }

    // Keep ExecutionEngine alive for the entire lifetime of BytecodeProgram (aliasing shared_ptr).
    auto owner = std::make_shared<OwnedBytecodeProgram>(
        OwnedBytecodeProgram{std::move(engine), std::move(first_prog)});
    return Result<std::shared_ptr<const BytecodeProgram>>::success(
        std::shared_ptr<const BytecodeProgram>(owner, owner->program.get()));
}

void collect_active_type_asts(const ActiveTypeDef& def,
                              std::unordered_set<const AstModule*>& seen,
                              std::vector<const AstModule*>& out) {
    auto add = [&](const std::shared_ptr<const AstModule>& mod) {
        if (mod && seen.insert(mod.get()).second) {
            out.push_back(mod.get());
        }
    };
    for (const auto& [_, mod] : def.invariants) {
        add(mod);
    }
    for (const auto& [_, mod] : def.properties) {
        add(mod);
    }
    for (const auto& [_, mod] : def.transition_guards) {
        add(mod);
    }
    if (def.constructor.has_value()) {
        add(def.constructor->precondition);
        add(def.constructor->body);
    }
    for (const ActiveMethodDef& m : def.methods) {
        add(m.precondition);
        add(m.body);
    }
    for (const auto& [_, mod] : def.migrations) {
        add(mod);
    }
}

std::vector<RepairDiagnostic> diagnostics_to_stage_repairs(SynthStage stage,
                                                           const std::vector<Diagnostic>& diags,
                                                           const SynthesisProfile& profile,
                                                           const ActiveType* target_active_type) {
    return enrich_diagnostics(stage, diags, profile, target_active_type);
}

}  // namespace

// ============================================================================
// SynthesisPipeline::verify_and_package
// ============================================================================

SynthesisResult SynthesisPipeline::verify_and_package(const SynthesisRequest& req,
                                                      const IBundleSealer& sealer,
                                                      int64_t now_ms) const {
    SynthesisResult res;
    res.keyed_seal = sealer.is_keyed();

    // Stage 0: Candidate hash & request pre-checks (always populate candidate_sha256 & keyed_seal)
    if (!req.payload_json.empty()) {
        res.candidate_sha256 = sha256_hex(std::string_view(req.payload_json));
    } else if (!req.payload_lite3.empty()) {
        res.candidate_sha256 = sha256_hex(std::span<const uint8_t>(req.payload_lite3));
    } else {
        res.candidate_sha256 = sha256_hex(std::span<const uint8_t>{});
    }

    if (req.payload_json.empty() && req.payload_lite3.empty()) {
        res.diagnostics.push_back(make_repair_diag(
            SynthStage::Decode,
            ErrorCode::WireDecodeError,
            "EmptyInput",
            "$",
            "SynthesisRequest requires either payload_json or payload_lite3"));
        return res;
    }
    if (!req.payload_json.empty() && !req.payload_lite3.empty()) {
        res.diagnostics.push_back(make_repair_diag(
            SynthStage::Decode,
            ErrorCode::WireDecodeError,
            "AmbiguousInput",
            "$",
            "SynthesisRequest must provide only one of payload_json or payload_lite3"));
        return res;
    }
    if (req.author_id.empty()) {
        res.diagnostics.push_back(make_repair_diag(
            SynthStage::Decode,
            ErrorCode::DomainValidationFailed,
            "MissingAuthorId",
            "$",
            "SynthesisRequest::author_id must not be empty"));
        return res;
    }

    const std::shared_ptr<const SynthesisProfile> profile = registry_.find(req.profile_name);
    if (!profile) {
        res.diagnostics.push_back(make_repair_diag(
            SynthStage::ProfilePolicy,
            ErrorCode::DomainValidationFailed,
            "UnknownProfile",
            "$",
            "SynthesisProfile '" + req.profile_name + "' is not registered"));
        return res;
    }

    const size_t input_size =
        !req.payload_json.empty() ? req.payload_json.size() : req.payload_lite3.size();
    if (input_size > profile->max_input_bytes) {
        res.diagnostics.push_back(make_repair_diag(
            SynthStage::Decode,
            ErrorCode::WireDecodeError,
            "InputLimitExceeded",
            "$",
            "Input size (" + std::to_string(input_size) + ") exceeds profile max_input_bytes (" +
                std::to_string(profile->max_input_bytes) + ")",
            std::to_string(profile->max_input_bytes),
            std::to_string(input_size)));
        return res;
    }

    // Stages 1, 2, 3: Decode, Policy Gate, Validate, Optimize, Compile & Canonical Serialize
    CompiledArtifact compiled;
    compiled.kind = profile->artifact_kind;

    if (profile->artifact_kind == ArtifactKind::AstModule) {
        Buffer staged;
        try {
            if (!req.payload_json.empty()) {
                lite3cpp::lite3_json::from_json_into(req.payload_json, staged);
            } else {
                staged = Buffer(req.payload_lite3.data(), req.payload_lite3.size());
            }
            if (!is_valid_object_view(staged.view())) {
                res.diagnostics.push_back(make_repair_diag(
                    SynthStage::Decode,
                    ErrorCode::WireDecodeError,
                    "WireDecodeError",
                    "$",
                    "AST module envelope root must be a JSON/Lite3 object"));
                return res;
            }
            // Inject canonical defaults for omitted envelope metadata; if schema_fingerprint IS
            // present, leave it untouched so decode_lite3 verifies exact match.
            if (staged.get_type_noexcept(0, kKeyVersion) == Type::Invalid) {
                staged.set_i64(0, kKeyVersion, 1);
            }
            if (staged.get_type_noexcept(0, kKeySchemaFingerprint) == Type::Invalid) {
                staged.set_str(
                    0, kKeySchemaFingerprint, format_fingerprint_hex(profile->schema->fingerprint()));
            }
            if (staged.get_type_noexcept(0, kKeyDialects) == Type::Invalid) {
                const size_t d_arr = staged.set_arr(0, kKeyDialects);
                for (const DialectInfo& d : profile->schema->dialects()) {
                    staged.arr_append_str(d_arr, d.name + "@" + std::to_string(d.version));
                }
            }
        } catch (const lite3cpp::exception& e) {
            res.diagnostics.push_back(make_repair_diag(
                SynthStage::Decode,
                ErrorCode::WireDecodeError,
                "WireDecodeError",
                "$",
                std::string("JSON/Lite3 parse error: ") + e.what()));
            return res;
        } catch (const std::exception& e) {
            res.diagnostics.push_back(make_repair_diag(
                SynthStage::Decode,
                ErrorCode::WireDecodeError,
                "WireDecodeError",
                "$",
                std::string("Input parse error: ") + e.what()));
            return res;
        }

        DecodeOptions dopts;
        dopts.verify_fingerprint = true;
        dopts.validate_on_decode = false;
        dopts.record_spans = true;
        dopts.limits = profile->validation_limits;

        auto dec = decode_lite3(staged, *profile->schema, dopts);
        if (!dec.ok()) {
            res.diagnostics = diagnostics_to_stage_repairs(
                SynthStage::Decode, dec.diagnostics(), *profile, req.target_active_type);
            return res;
        }

        AstModule mod = std::move(dec.value());

        // Stage 1: Profile Policy Gate (allowed ops, active props, root count, root categories)
        std::vector<Diagnostic> policy_diags = check_ast_ops_and_props(
            mod, *profile, req.target_active_type, /*check_target_active_props=*/true);

        if (mod.roots.size() < profile->min_roots || mod.roots.size() > profile->max_roots) {
            policy_diags.push_back(make_error(
                ErrorCode::ArityMismatch,
                "Module roots count violates profile bounds: expects between " +
                    std::to_string(profile->min_roots) + " and " +
                    std::to_string(profile->max_roots) + " children, got " +
                    std::to_string(mod.roots.size()),
                kInvalidNode,
                SourceSpan{0, 0, "/roots"}));
        }

        if (!profile->allowed_root_categories.empty()) {
            for (size_t i = 0; i < mod.roots.size(); ++i) {
                const NodeId rid = mod.roots[i];
                if (rid >= mod.nodes.size()) {
                    continue;
                }
                const NodeCategory rcat = mod.nodes[rid].category;
                const bool ok_cat =
                    std::find(profile->allowed_root_categories.begin(),
                              profile->allowed_root_categories.end(),
                              rcat) != profile->allowed_root_categories.end();
                if (!ok_cat) {
                    const std::string_view expected_cat =
                        category_name(profile->allowed_root_categories.front());
                    policy_diags.push_back(make_error(
                        ErrorCode::CategoryMismatch,
                        "Root " + std::to_string(i) + " category mismatch: expected " +
                            std::string(expected_cat) + ", got " + std::string(category_name(rcat)),
                        rid,
                        span_for_node(mod, rid)));
                }
            }
        }

        if (!policy_diags.empty()) {
            res.diagnostics = diagnostics_to_stage_repairs(
                SynthStage::ProfilePolicy, policy_diags, *profile, req.target_active_type);
            return res;
        }

        // Stage 2: 3-Tier Validation + Domain Validator + Root Return Type Check
        ValidationResult vr = Validator::validate(mod, *profile->schema, profile->validation_limits);
        if (vr.ok() && profile->domain_validator != nullptr) {
            auto dom_diags = profile->domain_validator(mod, *profile->schema);
            for (Diagnostic& d : dom_diags) {
                vr.diagnostics.push_back(std::move(d));
            }
        }
        if (vr.ok() && profile->expected_root_type != kTypeAny) {
            for (size_t i = 0; i < mod.roots.size(); ++i) {
                const NodeId rid = mod.roots[i];
                if (rid >= mod.nodes.size()) {
                    continue;
                }
                const TypeId actual_type = mod.nodes[rid].resolved_type;
                if (!Validator::is_type_compatible(actual_type, profile->expected_root_type)) {
                    vr.diagnostics.push_back(make_error(
                        ErrorCode::TypeMismatch,
                        "Root " + std::to_string(i) + " type mismatch: expected " +
                            std::string(profile->schema->type_name(profile->expected_root_type)) +
                            ", got " + std::string(profile->schema->type_name(actual_type)),
                        rid,
                        span_for_node(mod, rid)));
                }
            }
        }
        if (!vr.ok()) {
            res.diagnostics = diagnostics_to_stage_repairs(
                SynthStage::Validate, vr.diagnostics, *profile, req.target_active_type);
            return res;
        }

        // Stage 3: Canonical serialization (pre-inlining so lite3.active.prop stays intact) +
        //          Pass pipeline & Bytecode compilation (with property inlining)
        Buffer canonical_buf;
        auto enc_res = encode_lite3(mod, *profile->schema, canonical_buf);
        if (!enc_res.ok()) {
            res.diagnostics = diagnostics_to_stage_repairs(
                SynthStage::Compile, enc_res.diagnostics(), *profile, req.target_active_type);
            return res;
        }

        auto prog_res = compile_ast_to_owned_program(
            mod,
            *profile->schema,
            profile->validation_limits,
            profile->exec_limits.max_bytecode_ops,
            req.target_active_type,
            profile->expected_root_type);
        if (!prog_res.ok()) {
            res.diagnostics = diagnostics_to_stage_repairs(
                SynthStage::Compile, prog_res.diagnostics(), *profile, req.target_active_type);
            return res;
        }

        compiled.ast = std::make_shared<const AstModule>(std::move(mod));
        compiled.program = std::move(prog_res.value());
        compiled.canonical_payload_lite3 = canonical_buf.release();
    } else if (profile->artifact_kind == ArtifactKind::ActiveTypeSpec) {
        Result<std::shared_ptr<const ActiveType>> at_res =
            !req.payload_json.empty()
                ? ActiveType::compile_json(req.payload_json,
                                           req.active_type_registry,
                                           profile->schema,
                                           profile->exec_limits.vm_limits)
                : ActiveType::compile_lite3(
                      Buffer::from_view(req.payload_lite3.data(), req.payload_lite3.size()),
                      req.active_type_registry,
                      profile->schema,
                      profile->exec_limits.vm_limits);

        if (!at_res.ok()) {
            res.diagnostics = diagnostics_to_stage_repairs(
                SynthStage::Decode, at_res.diagnostics(), *profile, req.target_active_type);
            return res;
        }

        std::shared_ptr<const ActiveType> at = std::move(at_res.value());

        // Enforce profile policy & pre/post-inlining validation_limits across every deduplicated embedded AST
        std::unordered_set<const AstModule*> seen_asts;
        std::vector<const AstModule*> embedded_asts;
        collect_active_type_asts(at->def(), seen_asts, embedded_asts);
        collect_active_type_asts(at->flattened_def(), seen_asts, embedded_asts);

        const auto prop_map = build_prop_map(*at);

        std::vector<Diagnostic> policy_diags;
        std::vector<Diagnostic> val_diags;
        for (const AstModule* emb : embedded_asts) {
            auto pdiags = check_ast_ops_and_props(
                *emb, *profile, at.get(), /*check_target_active_props=*/false);
            for (Diagnostic& d : pdiags) {
                policy_diags.push_back(std::move(d));
            }
            if (policy_diags.empty()) {
                PassManager validate_only_pm;
                auto vr = validate_only_pm.run(*emb, *profile->schema, profile->validation_limits);
                if (!vr.ok()) {
                    for (const Diagnostic& d : vr.diagnostics()) {
                        val_diags.push_back(d);
                    }
                    continue;
                }
                if (!prop_map.empty()) {
                    auto inlined = inline_active_properties(*emb, *profile->schema, prop_map);
                    if (!inlined.ok()) {
                        for (const Diagnostic& d : inlined.diagnostics()) {
                            val_diags.push_back(d);
                        }
                        continue;
                    }
                    auto post_vr = validate_only_pm.run(
                        inlined.value(), *profile->schema, profile->validation_limits);
                    if (!post_vr.ok()) {
                        for (const Diagnostic& d : post_vr.diagnostics()) {
                            val_diags.push_back(d);
                        }
                        continue;
                    }
                }
                if (profile->domain_validator != nullptr) {
                    auto ddiags = profile->domain_validator(*vr.value(), *profile->schema);
                    for (Diagnostic& d : ddiags) {
                        if (d.severity == Severity::Error) {
                            val_diags.push_back(std::move(d));
                        }
                    }
                }
            }
        }

        if (!policy_diags.empty()) {
            res.diagnostics = diagnostics_to_stage_repairs(
                SynthStage::ProfilePolicy, policy_diags, *profile, at.get());
            return res;
        }
        if (!val_diags.empty()) {
            res.diagnostics = diagnostics_to_stage_repairs(
                SynthStage::Validate, val_diags, *profile, at.get());
            return res;
        }

        const size_t max_prog_ops = at->max_program_bytecode_ops();
        if (max_prog_ops > profile->exec_limits.max_bytecode_ops) {
            res.diagnostics.push_back(make_repair_diag(
                SynthStage::Compile,
                ErrorCode::NodeLimitExceeded,
                "NodeLimitExceeded",
                "$",
                "ActiveType compiled program bytecode size (" + std::to_string(max_prog_ops) +
                    ") exceeds max_bytecode_ops (" +
                    std::to_string(profile->exec_limits.max_bytecode_ops) + ")",
                std::to_string(profile->exec_limits.max_bytecode_ops),
                std::to_string(max_prog_ops)));
            return res;
        }

        Buffer canonical_buf;
        auto enc_res = at->encode_lite3(canonical_buf);
        if (!enc_res.ok()) {
            res.diagnostics = diagnostics_to_stage_repairs(
                SynthStage::Compile, enc_res.diagnostics(), *profile, at.get());
            return res;
        }

        compiled.active_type = std::move(at);
        compiled.canonical_payload_lite3 = canonical_buf.release();
    } else {
        // ArtifactKind::CustomEnvelope
        if (!profile->custom_envelope_codec) {
            res.diagnostics.push_back(make_repair_diag(
                SynthStage::Decode,
                ErrorCode::MissingHandler,
                "MissingCustomCodec",
                "$",
                "CustomEnvelope profile '" + profile->name + "' has no custom_envelope_codec"));
            return res;
        }

        CustomEnvelopeDecodeResult cres = profile->custom_envelope_codec(
            *profile,
            req.payload_json,
            std::span<const uint8_t>(req.payload_lite3),
            req.active_type_registry);
        if (!cres.ok) {
            if (!cres.diagnostics.empty()) {
                res.diagnostics = std::move(cres.diagnostics);
            } else {
                res.diagnostics.push_back(make_repair_diag(
                    SynthStage::Decode,
                    ErrorCode::WireDecodeError,
                    "CustomEnvelopeDecodeFailed",
                    "$",
                    "Custom envelope codec failed for profile '" + profile->name + "'"));
            }
            return res;
        }
        if (cres.canonical_payload_lite3.empty()) {
            res.diagnostics.push_back(make_repair_diag(
                SynthStage::Compile,
                ErrorCode::WireDecodeError,
                "EmptyCanonicalPayload",
                "$",
                "Custom envelope codec returned empty canonical_payload_lite3"));
            return res;
        }

        compiled.canonical_payload_lite3 = std::move(cres.canonical_payload_lite3);
        compiled.custom_compiled = std::move(cres.custom_compiled);
    }

    res.certificate.validated = true;
    res.certificate.dry_run_passed = true;
    res.certificate.dry_run_count = 0;

    // Stage 4: Sandboxed Dry-Run
    if (profile->require_dry_run_vectors && req.test_vectors.empty()) {
        res.certificate.dry_run_passed = false;
        res.diagnostics.push_back(make_repair_diag(
            SynthStage::DryRun,
            ErrorCode::DomainValidationFailed,
            "MissingTestVectors",
            "$",
            "Profile '" + profile->name + "' requires dry-run test vectors"));
        return res;
    }

    if (!req.test_vectors.empty()) {
        if (!profile->dry_run_evaluator) {
            res.certificate.dry_run_passed = false;
            res.diagnostics.push_back(make_repair_diag(
                SynthStage::DryRun,
                ErrorCode::MissingHandler,
                "MissingDryRunEvaluator",
                "$",
                "Profile '" + profile->name + "' has no dry_run_evaluator configured"));
            return res;
        }

        res.dry_run_results.reserve(req.test_vectors.size());
        for (size_t i = 0; i < req.test_vectors.size(); ++i) {
            const TestVector& vec = req.test_vectors[i];
            DryRunResult dr = profile->dry_run_evaluator(
                *profile, compiled, vec, profile->exec_limits, req.target_active_type);
            if (dr.name.empty()) {
                dr.name = !vec.name.empty() ? vec.name : ("vector_" + std::to_string(i));
            }

            const bool expected_ok = vec.expected_ok.value_or(true);
            const std::string vec_path = "$.test_vectors[" + std::to_string(i) + "]";

            if (dr.ok != expected_ok) {
                res.certificate.dry_run_passed = false;
                res.diagnostics.push_back(make_repair_diag(
                    SynthStage::DryRun,
                    ErrorCode::DomainValidationFailed,
                    expected_ok ? "DryRunFailed" : "DryRunUnexpectedSuccess",
                    vec_path,
                    expected_ok ? ("Dry-run vector '" + dr.name + "' failed: " + dr.error)
                                : ("Dry-run vector '" + dr.name + "' unexpectedly succeeded"),
                    expected_ok ? "ok" : "error",
                    dr.ok ? "ok" : (!dr.error.empty() ? dr.error : "error"),
                    vec.input_json));
            } else if (expected_ok && vec.expected_json.has_value()) {
                if (!canonical_json_equal(dr.actual_json, *vec.expected_json)) {
                    res.certificate.dry_run_passed = false;
                    dr.ok = false;
                    if (dr.error.empty()) {
                        dr.error = "Dry-run output mismatch";
                    }
                    res.diagnostics.push_back(make_repair_diag(
                        SynthStage::DryRun,
                        ErrorCode::DomainValidationFailed,
                        "DryRunOutputMismatch",
                        vec_path,
                        "Dry-run vector '" + dr.name + "' output did not match expected_json",
                        *vec.expected_json,
                        dr.actual_json,
                        vec.input_json));
                }
            }

            res.dry_run_results.push_back(std::move(dr));
        }
        res.certificate.dry_run_count = static_cast<uint32_t>(res.dry_run_results.size());
        if (!res.certificate.dry_run_passed) {
            return res;
        }
    }

    // Stage 5: Formal Proof Gate
    res.certificate.z3_status = ProofCheckStatus::Skipped;
    if (profile->formal_verifier) {
        std::vector<ProofCheckResult> checks = profile->formal_verifier(
            *profile,
            compiled,
            req.safety_invariants,
            req.z3_timeout_ms,
            req.active_type_registry,
            req.target_active_type);

        bool has_cex = false;
        bool has_unknown = false;
        bool has_proven = false;
        for (const ProofCheckResult& chk : checks) {
            if (chk.status == ProofCheckStatus::Counterexample) {
                has_cex = true;
                res.diagnostics.push_back(make_repair_diag(
                    SynthStage::FormalProof,
                    ErrorCode::DomainValidationFailed,
                    "Z3Counterexample",
                    "$",
                    "Formal verifier found counterexample for '" + chk.name + "': " + chk.detail,
                    "Proven",
                    "Counterexample",
                    chk.witness_json));
            } else if (chk.status == ProofCheckStatus::Unknown) {
                has_unknown = true;
                if (profile->require_exact_proof) {
                    res.diagnostics.push_back(make_repair_diag(
                        SynthStage::FormalProof,
                        ErrorCode::DomainValidationFailed,
                        "ProofUnknown",
                        "$",
                        "Formal verifier returned Unknown for '" + chk.name +
                            "' (exact proof required): " + chk.detail,
                        "Proven",
                        "Unknown",
                        chk.witness_json));
                }
            } else if (chk.status == ProofCheckStatus::Proven) {
                has_proven = true;
            }
        }

        if (has_cex) {
            res.certificate.z3_status = ProofCheckStatus::Counterexample;
        } else if (has_unknown) {
            res.certificate.z3_status = ProofCheckStatus::Unknown;
        } else if (has_proven) {
            res.certificate.z3_status = ProofCheckStatus::Proven;
        } else {
            res.certificate.z3_status = ProofCheckStatus::Skipped;
        }
        res.certificate.checks = std::move(checks);

        if (!res.diagnostics.empty()) {
            return res;
        }
    } else if (profile->require_exact_proof) {
        res.diagnostics.push_back(make_repair_diag(
            SynthStage::FormalProof,
            ErrorCode::MissingHandler,
            "MissingFormalVerifier",
            "$",
            "Profile '" + profile->name +
                "' requires exact formal proof but no formal_verifier hook is attached"));
        return res;
    }

    // Stage 6: Packaging & Cryptographic Sealing
    ExecutableBundleBuildSpec spec;
    spec.profile = profile->name;
    spec.artifact_kind = profile->artifact_kind;
    spec.schema_fingerprint = profile->schema->fingerprint();
    spec.payload_lite3 = std::span<const uint8_t>(compiled.canonical_payload_lite3);
    spec.exec_limits = profile->exec_limits;
    spec.provenance.author_id = req.author_id;
    spec.provenance.parent_bundle_id = req.parent_bundle_id;
    spec.provenance.created_at_ms = now_ms;
    spec.provenance.trust_tier = profile->trust_tier;
    spec.certificate = res.certificate;

    if (profile->trust_tier == TrustTier::PureReadOnly && profile->auto_approve_verified) {
        spec.lifecycle.status = BundleStatus::Approved;
        spec.lifecycle.approver_id = "auto:verified";
        spec.lifecycle.approved_at_ms = now_ms;
    } else {
        spec.lifecycle.status = BundleStatus::Verified;
    }

    auto sealed = encode_executable_bundle(spec, sealer);
    if (!sealed.ok()) {
        for (const Diagnostic& d : sealed.diagnostics()) {
            res.diagnostics.push_back(make_repair_diag(
                SynthStage::Seal, d.code, "SealFailed", "$", d.message));
        }
        return res;
    }

    Buffer& bundle_buf = sealed.value();
    if (const auto bid = bundle_buf.try_get_str(0, kKeyBundleId); bid.has_value()) {
        res.bundle_id = std::string(*bid);
    }
    res.ok = true;
    res.status = spec.lifecycle.status;
    res.bundle_lite3 = bundle_buf.release();
    return res;
}

// ============================================================================
// SynthesisPipeline::dry_run_bundle
// ============================================================================

Result<DryRunResult> SynthesisPipeline::dry_run_bundle(
    lite3cpp::BufferView bundle_view,
    const TestVector& vec,
    const IBundleSealer& sealer,
    bool require_keyed_seal,
    const ActiveTypeRegistry* active_type_registry,
    const ActiveType* target_active_type) const {
    // 1. Verify cryptographic seal & integrity before trusting the profile name
    auto inspected = inspect_bundle(bundle_view, sealer, require_keyed_seal);
    if (!inspected.ok()) {
        return Result<DryRunResult>::failure(inspected.diagnostics());
    }

    const std::shared_ptr<const SynthesisProfile> profile = registry_.find(inspected.value().profile);
    if (!profile) {
        return Result<DryRunResult>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Bundle profile '" + inspected.value().profile + "' is not registered"));
    }

    // 2. Enforce full unpack checks (allows VERIFIED & APPROVED, rejects PROPOSED & REVOKED,
    //    checks schema fingerprint and exec_limits <= profile->exec_limits)
    UnpackOptions uopts;
    uopts.require_keyed_seal = require_keyed_seal;
    uopts.allow_verified_only = true;
    uopts.max_allowed_limits = profile->exec_limits;

    auto unpacked = unpack_verified_bundle(
        bundle_view, profile->name, profile->schema->fingerprint(), sealer, uopts);
    if (!unpacked.ok()) {
        return Result<DryRunResult>::failure(unpacked.diagnostics());
    }
    const VerifiedBundleView& view = unpacked.value();

    if (view.artifact_kind != profile->artifact_kind) {
        return Result<DryRunResult>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Bundle artifact_kind mismatch (bundle='" +
                std::string(artifact_kind_name(view.artifact_kind)) + "', profile='" +
                std::string(artifact_kind_name(profile->artifact_kind)) + "')"));
    }

    if (!profile->dry_run_evaluator) {
        return Result<DryRunResult>::failure(make_error(
            ErrorCode::MissingHandler,
            "Profile '" + profile->name + "' has no dry_run_evaluator configured"));
    }

    // 3. Compile payload_bytes according to profile->artifact_kind
    CompiledArtifact compiled;
    compiled.kind = profile->artifact_kind;

    if (profile->artifact_kind == ArtifactKind::AstModule) {
        const Buffer payload_buf =
            Buffer::from_view(view.payload_bytes.data(), view.payload_bytes.size());
        DecodeOptions dopts;
        dopts.verify_fingerprint = true;
        dopts.validate_on_decode = true;
        dopts.record_spans = false;
        dopts.limits = profile->validation_limits;

        auto dec = decode_lite3(payload_buf, *profile->schema, dopts);
        if (!dec.ok()) {
            return Result<DryRunResult>::failure(dec.diagnostics());
        }

        auto prog_res = compile_ast_to_owned_program(
            dec.value(),
            *profile->schema,
            profile->validation_limits,
            view.exec_limits.max_bytecode_ops,
            target_active_type,
            profile->expected_root_type);
        if (!prog_res.ok()) {
            return Result<DryRunResult>::failure(prog_res.diagnostics());
        }

        compiled.ast = std::make_shared<const AstModule>(std::move(dec.value()));
        compiled.program = std::move(prog_res.value());
    } else if (profile->artifact_kind == ArtifactKind::ActiveTypeSpec) {
        const Buffer payload_buf =
            Buffer::from_view(view.payload_bytes.data(), view.payload_bytes.size());
        auto at_res = ActiveType::compile_lite3(
            payload_buf, active_type_registry, profile->schema, view.exec_limits.vm_limits);
        if (!at_res.ok()) {
            return Result<DryRunResult>::failure(at_res.diagnostics());
        }
        if (at_res.value()->max_program_bytecode_ops() > view.exec_limits.max_bytecode_ops) {
            return Result<DryRunResult>::failure(make_error(
                ErrorCode::NodeLimitExceeded,
                "ActiveType bytecode size exceeds bundle max_bytecode_ops"));
        }
        compiled.active_type = std::move(at_res.value());
    } else {
        if (!profile->custom_envelope_codec) {
            return Result<DryRunResult>::failure(make_error(
                ErrorCode::MissingHandler,
                "CustomEnvelope profile '" + profile->name + "' has no custom_envelope_codec"));
        }
        CustomEnvelopeDecodeResult cres = profile->custom_envelope_codec(
            *profile, {}, view.payload_bytes, active_type_registry);
        if (!cres.ok) {
            return Result<DryRunResult>::failure(make_error(
                ErrorCode::WireDecodeError,
                cres.diagnostics.empty() ? "Custom envelope decode failed"
                                         : cres.diagnostics.front().message));
        }
        compiled.custom_compiled = std::move(cres.custom_compiled);
    }

    // 4. Execute dry-run under the bundle's pinned exec_limits
    DryRunResult dr = profile->dry_run_evaluator(
        *profile, compiled, vec, view.exec_limits, target_active_type);
    if (dr.name.empty()) {
        dr.name = vec.name;
    }
    return Result<DryRunResult>::success(std::move(dr));
}

}  // namespace dendron::synth
