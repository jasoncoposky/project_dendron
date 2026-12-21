#include "dendron/synth_z3.hpp"

#include "dendron/active_z3.hpp"
#include "dendron/smt_z3.hpp"
#include "json_writer.hpp"

#include "exception.hpp"
#include "json.hpp"
#include "node.hpp"

#include <z3++.h>

#include <charconv>
#include <chrono>
#include <cinttypes>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace dendron::synth {

namespace {

using detail::JsonWriter;
using lite3cpp::Buffer;
using lite3cpp::BufferView;
using lite3cpp::HashedKey;
using lite3cpp::Type;

inline constexpr HashedKey kKeyVersion("version");
inline constexpr HashedKey kKeySchemaFingerprint("schema_fingerprint");
inline constexpr HashedKey kKeyDialects("dialects");
inline constexpr HashedKey kKeyRoots("roots");
inline constexpr HashedKey kKeyOp("op");

inline constexpr uint32_t kHashPath = djb2_hash("path");
inline constexpr uint32_t kHashKey = djb2_hash("key");
inline constexpr uint32_t kHashSrc = djb2_hash("src");
inline constexpr uint32_t kHashDst = djb2_hash("dst");
inline constexpr uint32_t kHashKeys = djb2_hash("keys");
inline constexpr uint32_t kHashFrom = djb2_hash("from");
inline constexpr uint32_t kHashTo = djb2_hash("to");
inline constexpr uint32_t kHashName = djb2_hash("name");
inline constexpr uint32_t kHashSet = djb2_hash("set");
inline constexpr uint32_t kHashValue = djb2_hash("value");

[[nodiscard]] uint64_t elapsed_ms_since(std::chrono::steady_clock::time_point start) noexcept {
    const auto delta = std::chrono::steady_clock::now() - start;
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(delta).count();
    return ms > 0 ? static_cast<uint64_t>(ms) : 0ULL;
}

// Z3 4.8.12 API Safety: never call z3::expr::is_string()
[[nodiscard]] bool is_string_expr(const z3::expr& e) {
    return Z3_is_string_sort(e.ctx(), e.get_sort());
}

[[nodiscard]] bool is_concrete_scalar_type(TypeId t) noexcept {
    return t == kTypeBool || t == kTypeInt64 || t == kTypeFloat64 || t == kTypeString;
}

[[nodiscard]] bool is_non_scalar_field_type(TypeId t) noexcept {
    return t == kTypeBytes || t == kTypeMap || t == kTypeList;
}

[[nodiscard]] bool is_known_field_type(TypeId t) noexcept {
    return is_concrete_scalar_type(t) || is_non_scalar_field_type(t);
}

[[nodiscard]] TypeId effective_field_type(const FieldSpec& fs) noexcept {
    if (is_known_field_type(fs.type)) {
        return fs.type;
    }
    if (!fs.enum_values.empty()) {
        return kTypeString;
    }
    if (fs.min_f64.has_value() || fs.max_f64.has_value()) {
        return kTypeFloat64;
    }
    if (fs.min_i64.has_value() || fs.max_i64.has_value()) {
        return kTypeInt64;
    }
    return fs.type;
}

[[nodiscard]] OpId find_op_or_invalid(const Schema& schema, std::string_view name) noexcept {
    if (auto id = schema.find_op(name)) {
        return *id;
    }
    return kInvalidOp;
}

[[nodiscard]] std::string format_fingerprint_hex(uint64_t fp) {
    char buf[20];
    std::snprintf(buf, sizeof(buf), "0x%016" PRIx64, fp);
    return std::string(buf);
}

[[nodiscard]] bool is_valid_object_view(BufferView view) noexcept {
    if (view.empty() || view.size() < lite3cpp::config::node_size) {
        return false;
    }
    const auto* root_packed =
        reinterpret_cast<const lite3cpp::PackedNodeLayout*>(view.data());
    return lite3cpp::NodeView(root_packed).type() == Type::Object;
}

[[nodiscard]] std::string format_diagnostics(const std::vector<Diagnostic>& diags) {
    if (diags.empty()) {
        return "unknown error";
    }
    return diags.front().message;
}

[[nodiscard]] z3::expr real_from_f64(z3::context& ctx, double v) {
    if (!std::isfinite(v)) {
        throw std::runtime_error("Non-finite float64 bound in ActiveType FieldSpec");
    }
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.17g", v);
    return ctx.real_val(buf);
}

[[nodiscard]] std::string_view path_leaf_segment(std::string_view path) noexcept {
    const size_t dot = path.rfind('.');
    if (dot == std::string_view::npos) {
        return path;
    }
    return path.substr(dot + 1);
}

void configure_solver(z3::context& ctx, z3::solver& solver, uint32_t timeout_ms) {
    z3::params p(ctx);
    p.set("timeout", timeout_ms);
    solver.set(p);
}

[[nodiscard]] std::unordered_map<std::string, std::shared_ptr<const AstModule>> build_prop_map(
    const ActiveType& type) {
    std::unordered_map<std::string, std::shared_ptr<const AstModule>> out;
    const auto& props = type.flattened_def().properties;
    out.reserve(props.size());
    for (const auto& [name, mod] : props) {
        out.emplace(name, mod);
    }
    return out;
}

[[nodiscard]] bool ast_contains_op(const AstModule& mod, NodeId id, OpId target_op) {
    if (target_op == kInvalidOp || id >= mod.nodes.size()) {
        return false;
    }
    NodeView nv(&mod, id);
    if (nv.op() == target_op) {
        return true;
    }
    for (NodeId cid : nv.children()) {
        if (ast_contains_op(mod, cid, target_op)) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool ast_contains_var(const AstModule& mod,
                                    NodeId id,
                                    OpId op_var,
                                    std::string_view var_name) {
    if (op_var == kInvalidOp || id >= mod.nodes.size()) {
        return false;
    }
    NodeView nv(&mod, id);
    if (nv.op() == op_var) {
        if (const AttrEntry* na = nv.find_attr_hashed(kHashName, "name");
            na && na->value.type_id() == kTypeString && na->value.as_string_view() == var_name) {
            return true;
        }
    }
    for (NodeId cid : nv.children()) {
        if (ast_contains_var(mod, cid, op_var, var_name)) {
            return true;
        }
    }
    return false;
}

template <typename Fn>
[[nodiscard]] std::vector<ProofCheckResult> run_z3_hook_boundary(std::string_view hook_label,
                                                                 Fn&& fn) noexcept {
    std::vector<ProofCheckResult> checks;
    try {
        fn(checks);
    } catch (const z3::exception& e) {
        checks.push_back(ProofCheckResult{
            std::string(hook_label),
            ProofCheckStatus::Unknown,
            0,
            std::string("Z3 exception: ") + e.msg(),
            "",
        });
    } catch (const std::exception& e) {
        checks.push_back(ProofCheckResult{
            std::string(hook_label),
            ProofCheckStatus::Unknown,
            0,
            std::string("Exception during ") + std::string(hook_label) + ": " + e.what(),
            "",
        });
    } catch (...) {
        checks.push_back(ProofCheckResult{
            std::string(hook_label),
            ProofCheckStatus::Unknown,
            0,
            "Unknown exception during " + std::string(hook_label),
            "",
        });
    }
    return checks;
}

// ============================================================================
// JSON Witness Serialization Helpers
// ============================================================================

[[nodiscard]] std::string_view trim_ws(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\n' ||
                           sv.front() == '\r')) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\n' ||
                           sv.back() == '\r')) {
        sv.remove_suffix(1);
    }
    return sv;
}

[[nodiscard]] std::optional<int64_t> parse_z3_i64_text(std::string_view sv) noexcept {
    sv = trim_ws(sv);
    if (sv.empty()) {
        return std::nullopt;
    }
    bool neg = false;
    if (sv.size() >= 4 && sv.front() == '(' && sv.back() == ')') {
        std::string_view inner = trim_ws(sv.substr(1, sv.size() - 2));
        if (inner.starts_with("- ")) {
            neg = true;
            sv = trim_ws(inner.substr(2));
        }
    }
    int64_t val = 0;
    const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), val);
    if (ec != std::errc{} || ptr != sv.data() + sv.size()) {
        return std::nullopt;
    }
    if (neg) {
        if (val == INT64_MIN) {
            return std::nullopt;
        }
        val = -val;
    }
    return val;
}

[[nodiscard]] std::optional<double> parse_z3_f64_text(std::string_view sv) {
    sv = trim_ws(sv);
    if (sv.empty()) {
        return std::nullopt;
    }
    if (sv.size() >= 4 && sv.front() == '(' && sv.back() == ')') {
        std::string_view inner = trim_ws(sv.substr(1, sv.size() - 2));
        if (inner.starts_with("- ")) {
            auto sub = parse_z3_f64_text(inner.substr(2));
            if (sub.has_value()) {
                return -(*sub);
            }
            return std::nullopt;
        }
        if (inner.starts_with("/ ")) {
            std::string_view rest = trim_ws(inner.substr(2));
            size_t split = std::string_view::npos;
            int depth = 0;
            for (size_t i = 0; i < rest.size(); ++i) {
                if (rest[i] == '(') {
                    ++depth;
                } else if (rest[i] == ')') {
                    --depth;
                } else if ((rest[i] == ' ' || rest[i] == '\t') && depth == 0) {
                    split = i;
                    break;
                }
            }
            if (split != std::string_view::npos) {
                auto num = parse_z3_f64_text(rest.substr(0, split));
                auto den = parse_z3_f64_text(rest.substr(split + 1));
                if (num.has_value() && den.has_value() && *den != 0.0) {
                    const double q = *num / *den;
                    if (std::isfinite(q)) {
                        return q;
                    }
                }
            }
            return std::nullopt;
        }
    }

    std::string tmp(sv);
    char* end = nullptr;
    const double d = std::strtod(tmp.c_str(), &end);
    if (end == tmp.c_str() || *end != '\0' || !std::isfinite(d)) {
        return std::nullopt;
    }
    return d;
}

void write_z3_expr_json(JsonWriter& w, const z3::expr& val) {
    if (val.is_string_value()) {
        w.str(val.get_string());
        return;
    }
    if (val.is_bool()) {
        w.boolean(val.is_true());
        return;
    }
    if (val.is_int()) {
        int64_t iv = 0;
        if (val.is_numeral() && val.is_numeral_i64(iv)) {
            w.i64(iv);
            return;
        }
        const std::string s = val.to_string();
        if (auto parsed = parse_z3_i64_text(s)) {
            w.i64(*parsed);
            return;
        }
        w.str(s);
        return;
    }
    if (val.is_real()) {
        double dv = 0.0;
        if (val.is_numeral() && val.is_numeral(dv) && std::isfinite(dv)) {
            w.f64(dv);
            return;
        }
        const std::string s = val.to_string();
        if (auto parsed = parse_z3_f64_text(s)) {
            w.f64(*parsed);
            return;
        }
        w.str(s);
        return;
    }
    w.str(val.to_string());
}

void write_typed_assignment_json(JsonWriter& w, std::string_view raw, TypeId type_hint) {
    if (type_hint == kTypeString) {
        w.str(raw);
        return;
    }
    if (type_hint == kTypeBool) {
        if (raw == "true") {
            w.boolean(true);
            return;
        }
        if (raw == "false") {
            w.boolean(false);
            return;
        }
        w.str(raw);
        return;
    }
    if (type_hint == kTypeInt64) {
        if (auto iv = parse_z3_i64_text(raw)) {
            w.i64(*iv);
            return;
        }
        w.str(raw);
        return;
    }
    if (type_hint == kTypeFloat64) {
        if (auto dv = parse_z3_f64_text(raw)) {
            w.f64(*dv);
            return;
        }
        w.str(raw);
        return;
    }

    if (raw == "true") {
        w.boolean(true);
        return;
    }
    if (raw == "false") {
        w.boolean(false);
        return;
    }
    if (auto iv = parse_z3_i64_text(raw)) {
        w.i64(*iv);
        return;
    }
    if (auto dv = parse_z3_f64_text(raw)) {
        w.f64(*dv);
        return;
    }
    w.str(raw);
}

[[nodiscard]] std::string make_reason_witness_json(std::string_view reason,
                                                   std::string_view detail = {}) {
    JsonWriter w(128);
    w.ch('{');
    w.key("reason");
    w.str(reason);
    if (!detail.empty()) {
        w.ch(',');
        w.key("detail");
        w.str(detail);
    }
    w.ch('}');
    return std::move(w).finish();
}

[[nodiscard]] std::string serialize_active_counterexample_json(
    const ActiveCounterexample& cex,
    const ActiveType& primary_type,
    const ActiveType* old_type_opt = nullptr) {
    std::map<std::string, TypeId, std::less<>> new_types;
    for (const FieldSpec& fs : primary_type.flattened_def().fields) {
        new_types.insert_or_assign(fs.name, effective_field_type(fs));
    }
    std::map<std::string, TypeId, std::less<>> old_types;
    const ActiveType& old_t = old_type_opt ? *old_type_opt : primary_type;
    for (const FieldSpec& fs : old_t.flattened_def().fields) {
        old_types.insert_or_assign(fs.name, effective_field_type(fs));
    }

    struct GroupData {
        std::map<std::string, std::string, std::less<>> values;
        std::map<std::string, bool, std::less<>> has;
        bool seen = false;
    };

    GroupData self_g;
    GroupData old_g;
    GroupData new_g;
    GroupData ctx_g;
    GroupData other_g;

    for (const auto& [k, v] : cex.assignments) {
        const std::string_view sv(k);
        if (sv.starts_with("self.has.")) {
            self_g.seen = true;
            self_g.has.insert_or_assign(std::string(sv.substr(9)), v == "true");
        } else if (sv.starts_with("self.")) {
            self_g.seen = true;
            self_g.values.insert_or_assign(std::string(sv.substr(5)), v);
        } else if (sv.starts_with("old.has.")) {
            old_g.seen = true;
            old_g.has.insert_or_assign(std::string(sv.substr(8)), v == "true");
        } else if (sv.starts_with("old.")) {
            old_g.seen = true;
            old_g.values.insert_or_assign(std::string(sv.substr(4)), v);
        } else if (sv.starts_with("new.has.")) {
            new_g.seen = true;
            new_g.has.insert_or_assign(std::string(sv.substr(8)), v == "true");
        } else if (sv.starts_with("new.")) {
            new_g.seen = true;
            new_g.values.insert_or_assign(std::string(sv.substr(4)), v);
        } else if (sv.starts_with("ctx.")) {
            ctx_g.seen = true;
            ctx_g.values.insert_or_assign(std::string(sv.substr(4)), v);
        } else {
            other_g.seen = true;
            other_g.values.insert_or_assign(k, v);
        }
    }

    auto write_group = [](JsonWriter& w,
                          const GroupData& g,
                          const std::map<std::string, TypeId, std::less<>>* type_map) {
        w.ch('{');
        std::set<std::string, std::less<>> keys;
        for (const auto& [k, _] : g.values) keys.insert(k);
        for (const auto& [k, _] : g.has) keys.insert(k);

        bool first = true;
        for (const std::string& k : keys) {
            const auto hit = g.has.find(k);
            if (hit != g.has.end() && !hit->second) {
                continue;
            }
            if (!first) w.ch(',');
            first = false;
            w.key(k);
            const auto vit = g.values.find(k);
            if (vit == g.values.end()) {
                w.boolean(true);
            } else {
                TypeId hint = kTypeAny;
                if (type_map != nullptr) {
                    if (auto tit = type_map->find(k); tit != type_map->end()) {
                        hint = tit->second;
                    }
                }
                write_typed_assignment_json(w, vit->second, hint);
            }
        }
        w.ch('}');
    };

    const bool is_transition = old_g.seen || new_g.seen;

    JsonWriter w(256);
    w.ch('{');
    bool first_section = true;
    auto emit_section = [&](std::string_view name,
                            const GroupData& g,
                            const std::map<std::string, TypeId, std::less<>>* type_map) {
        if (!first_section) w.ch(',');
        first_section = false;
        w.key(name);
        write_group(w, g, type_map);
    };

    if (is_transition) {
        emit_section("old", old_g, &old_types);
        emit_section("new", new_g, &new_types);
        emit_section("ctx", ctx_g, nullptr);
        if (self_g.seen) {
            emit_section("self", self_g, &old_types);
        }
    } else {
        emit_section("self", self_g, &new_types);
        emit_section("ctx", ctx_g, nullptr);
    }
    if (other_g.seen) {
        emit_section("other", other_g, nullptr);
    }
    w.ch('}');
    return std::move(w).finish();
}

// ============================================================================
// Cached Ops & Pure-AST Type Prescanner (No Z3 Dependency)
// ============================================================================

struct CachedOps {
    OpId lit_null = kInvalidOp;
    OpId lit_bool = kInvalidOp;
    OpId lit_i64 = kInvalidOp;
    OpId lit_f64 = kInvalidOp;
    OpId lit_str = kInvalidOp;
    OpId lit_list = kInvalidOp;

    OpId all_of = kInvalidOp;
    OpId any_of = kInvalidOp;
    OpId logic_not = kInvalidOp;
    OpId ite = kInvalidOp;

    OpId eq = kInvalidOp;
    OpId neq = kInvalidOp;
    OpId lt = kInvalidOp;
    OpId lte = kInvalidOp;
    OpId gt = kInvalidOp;
    OpId gte = kInvalidOp;
    OpId cmp_in = kInvalidOp;
    OpId prefix = kInvalidOp;
    OpId between = kInvalidOp;

    OpId add = kInvalidOp;
    OpId sub = kInvalidOp;
    OpId mul = kInvalidOp;
    OpId div = kInvalidOp;
    OpId neg = kInvalidOp;

    OpId ctrl_seq = kInvalidOp;
    OpId ctrl_if = kInvalidOp;
    OpId ctrl_let = kInvalidOp;
    OpId ctrl_var = kInvalidOp;
    OpId ctrl_for_each = kInvalidOp;
    OpId ctrl_return = kInvalidOp;
    OpId ctrl_break = kInvalidOp;
    OpId ctrl_halt = kInvalidOp;
    OpId ctrl_delay = kInvalidOp;

    OpId lens_get = kInvalidOp;
    OpId lens_has = kInvalidOp;
    OpId lens_ctx_get = kInvalidOp;
    OpId lens_set = kInvalidOp;
    OpId lens_set_if_missing = kInvalidOp;
    OpId lens_copy_field = kInvalidOp;
    OpId lens_copy_all = kInvalidOp;
    OpId lens_copy_all_except = kInvalidOp;
    OpId lens_drop = kInvalidOp;
    OpId lens_rename = kInvalidOp;
    OpId lens_mask = kInvalidOp;
    OpId lens_for_each_field = kInvalidOp;

    OpId active_prop = kInvalidOp;
    OpId active_old_get = kInvalidOp;
    OpId active_old_has = kInvalidOp;
    OpId active_old_prop = kInvalidOp;
    OpId active_new_get = kInvalidOp;
    OpId active_new_has = kInvalidOp;
    OpId active_new_prop = kInvalidOp;

    explicit CachedOps(const Schema& s) noexcept
        : lit_null(find_op_or_invalid(s, "core.literal.null")),
          lit_bool(find_op_or_invalid(s, "core.literal.bool")),
          lit_i64(find_op_or_invalid(s, "core.literal.i64")),
          lit_f64(find_op_or_invalid(s, "core.literal.f64")),
          lit_str(find_op_or_invalid(s, "core.literal.str")),
          lit_list(find_op_or_invalid(s, "core.literal.list")),
          all_of(find_op_or_invalid(s, "core.logic.all_of")),
          any_of(find_op_or_invalid(s, "core.logic.any_of")),
          logic_not(find_op_or_invalid(s, "core.logic.not")),
          ite(find_op_or_invalid(s, "core.logic.ite")),
          eq(find_op_or_invalid(s, "core.cmp.eq")),
          neq(find_op_or_invalid(s, "core.cmp.neq")),
          lt(find_op_or_invalid(s, "core.cmp.lt")),
          lte(find_op_or_invalid(s, "core.cmp.lte")),
          gt(find_op_or_invalid(s, "core.cmp.gt")),
          gte(find_op_or_invalid(s, "core.cmp.gte")),
          cmp_in(find_op_or_invalid(s, "core.cmp.in")),
          prefix(find_op_or_invalid(s, "core.cmp.prefix")),
          between(find_op_or_invalid(s, "core.cmp.between")),
          add(find_op_or_invalid(s, "core.arith.add")),
          sub(find_op_or_invalid(s, "core.arith.sub")),
          mul(find_op_or_invalid(s, "core.arith.mul")),
          div(find_op_or_invalid(s, "core.arith.div")),
          neg(find_op_or_invalid(s, "core.arith.neg")),
          ctrl_seq(find_op_or_invalid(s, "core.control.seq")),
          ctrl_if(find_op_or_invalid(s, "core.control.if")),
          ctrl_let(find_op_or_invalid(s, "core.control.let")),
          ctrl_var(find_op_or_invalid(s, "core.control.var")),
          ctrl_for_each(find_op_or_invalid(s, "core.control.for_each")),
          ctrl_return(find_op_or_invalid(s, "core.control.return")),
          ctrl_break(find_op_or_invalid(s, "core.control.break")),
          ctrl_halt(find_op_or_invalid(s, "core.control.halt")),
          ctrl_delay(find_op_or_invalid(s, "core.control.delay")),
          lens_get(find_op_or_invalid(s, "lite3.lens.get")),
          lens_has(find_op_or_invalid(s, "lite3.lens.has")),
          lens_ctx_get(find_op_or_invalid(s, "lite3.lens.ctx_get")),
          lens_set(find_op_or_invalid(s, "lite3.lens.set")),
          lens_set_if_missing(find_op_or_invalid(s, "lite3.lens.set_if_missing")),
          lens_copy_field(find_op_or_invalid(s, "lite3.lens.copy_field")),
          lens_copy_all(find_op_or_invalid(s, "lite3.lens.copy_all")),
          lens_copy_all_except(find_op_or_invalid(s, "lite3.lens.copy_all_except")),
          lens_drop(find_op_or_invalid(s, "lite3.lens.drop")),
          lens_rename(find_op_or_invalid(s, "lite3.lens.rename")),
          lens_mask(find_op_or_invalid(s, "lite3.lens.mask")),
          lens_for_each_field(find_op_or_invalid(s, "lite3.lens.for_each_field")),
          active_prop(find_op_or_invalid(s, "lite3.active.prop")),
          active_old_get(find_op_or_invalid(s, "lite3.active.old_get")),
          active_old_has(find_op_or_invalid(s, "lite3.active.old_has")),
          active_old_prop(find_op_or_invalid(s, "lite3.active.old_prop")),
          active_new_get(find_op_or_invalid(s, "lite3.active.new_get")),
          active_new_has(find_op_or_invalid(s, "lite3.active.new_has")),
          active_new_prop(find_op_or_invalid(s, "lite3.active.new_prop")) {}
};

[[nodiscard]] bool ast_uses_transition_ops(const AstModule& mod, const CachedOps& ops) {
    if (mod.roots.empty()) {
        return false;
    }
    const NodeId root = mod.roots[0];
    return ast_contains_op(mod, root, ops.active_old_get) ||
           ast_contains_op(mod, root, ops.active_old_has) ||
           ast_contains_op(mod, root, ops.active_old_prop) ||
           ast_contains_op(mod, root, ops.active_new_get) ||
           ast_contains_op(mod, root, ops.active_new_has) ||
           ast_contains_op(mod, root, ops.active_new_prop);
}

enum class BufView : uint8_t {
    In = 0,
    Out = 1,
};

struct AstTypePrescanner {
    std::map<std::string, TypeId, std::less<>> in_field_types;
    std::map<std::string, TypeId, std::less<>> out_field_types;
    std::map<std::string, TypeId, std::less<>> ctx_types;
    std::set<std::string, std::less<>> field_universe;
    std::set<std::string, std::less<>> touched_fields;
    std::set<std::string, std::less<>> touched_ctx;
    bool has_conflict = false;
    std::string conflict_reason;

    void seed_from_active_type(const ActiveType* target_at, bool seed_out = false) {
        if (!target_at) return;
        for (const FieldSpec& fs : target_at->flattened_def().fields) {
            const TypeId eff = effective_field_type(fs);
            if (is_known_field_type(eff)) {
                in_field_types.insert_or_assign(fs.name, eff);
                if (seed_out) {
                    out_field_types.insert_or_assign(fs.name, eff);
                }
            }
            field_universe.insert(fs.name);
        }
    }

    void record_conflict(std::string reason) {
        has_conflict = true;
        if (conflict_reason.empty()) {
            conflict_reason = std::move(reason);
        }
    }

    struct InferenceState {
        std::map<std::string, TypeId, std::less<>> local_types;
        bool changed = false;
    };

    void record_field_type(BufView view, std::string_view path, TypeId t, InferenceState& st) {
        field_universe.emplace(path);
        if (!is_known_field_type(t)) return;
        auto& target = (view == BufView::Out) ? out_field_types : in_field_types;
        auto it = target.find(path);
        if (it == target.end() || !is_known_field_type(it->second)) {
            target.insert_or_assign(std::string(path), t);
            st.changed = true;
        } else if (it->second != t) {
            record_conflict("Conflicting inferred sorts for field '" + std::string(path) + "'");
        }
    }

    void record_ctx_type(std::string_view path, TypeId t, InferenceState& st) {
        touched_ctx.emplace(path);
        if (!is_known_field_type(t)) return;
        auto it = ctx_types.find(path);
        if (it == ctx_types.end() || !is_known_field_type(it->second)) {
            ctx_types.insert_or_assign(std::string(path), t);
            st.changed = true;
        } else if (it->second != t) {
            record_conflict("Conflicting inferred sorts for context field 'ctx." +
                            std::string(path) + "'");
        }
    }

    [[nodiscard]] TypeId infer_expr_type(const AstModule& mod,
                                         NodeId id,
                                         const CachedOps& ops,
                                         BufView default_view,
                                         const InferenceState& st) const {
        if (id >= mod.nodes.size()) return kTypeAny;
        NodeView nv(&mod, id);
        const OpId op = nv.op();

        if (op == ops.lit_bool) return kTypeBool;
        if (op == ops.lit_i64) return kTypeInt64;
        if (op == ops.lit_f64) return kTypeFloat64;
        if (op == ops.lit_str) return kTypeString;

        if (op == ops.all_of || op == ops.any_of || op == ops.logic_not || op == ops.eq ||
            op == ops.neq || op == ops.lt || op == ops.lte || op == ops.gt || op == ops.gte ||
            op == ops.cmp_in || op == ops.prefix || op == ops.between || op == ops.lens_has ||
            op == ops.active_old_has || op == ops.active_new_has) {
            return kTypeBool;
        }

        if (op == ops.add || op == ops.sub || op == ops.mul || op == ops.div || op == ops.neg) {
            for (NodeId cid : nv.children()) {
                if (infer_expr_type(mod, cid, ops, default_view, st) == kTypeFloat64) {
                    return kTypeFloat64;
                }
            }
            return kTypeInt64;
        }

        if (op == ops.ite) {
            const auto ch = nv.children();
            if (ch.size() >= 3) {
                const TypeId tt = infer_expr_type(mod, ch[1], ops, default_view, st);
                if (is_known_field_type(tt)) return tt;
                return infer_expr_type(mod, ch[2], ops, default_view, st);
            }
            return kTypeAny;
        }

        if (op == ops.ctrl_var) {
            if (const AttrEntry* na = nv.find_attr_hashed(kHashName, "name");
                na && na->value.type_id() == kTypeString) {
                if (na->value.as_string_view() == "$result") {
                    return kTypeBool;
                }
                if (auto it = st.local_types.find(na->value.as_string_view());
                    it != st.local_types.end()) {
                    return it->second;
                }
            }
            return kTypeAny;
        }

        if (op == ops.lens_ctx_get) {
            if (const AttrEntry* pa = nv.find_attr_hashed(kHashPath, "path");
                pa && pa->value.type_id() == kTypeString) {
                if (auto it = ctx_types.find(pa->value.as_string_view()); it != ctx_types.end()) {
                    return it->second;
                }
            }
            return kTypeAny;
        }

        if (op == ops.lens_get || op == ops.active_old_get || op == ops.active_new_get) {
            if (const AttrEntry* pa = nv.find_attr_hashed(kHashPath, "path");
                pa && pa->value.type_id() == kTypeString) {
                const BufView v = (op == ops.active_old_get)
                                      ? BufView::In
                                      : ((op == ops.active_new_get) ? BufView::Out : default_view);
                const auto& m = (v == BufView::Out) ? out_field_types : in_field_types;
                if (auto it = m.find(pa->value.as_string_view());
                    it != m.end() && is_known_field_type(it->second)) {
                    return it->second;
                }
            }
            return kTypeAny;
        }

        return kTypeAny;
    }

    void propagate_expected_type(const AstModule& mod,
                                 NodeId id,
                                 TypeId expected,
                                 const CachedOps& ops,
                                 BufView default_view,
                                 InferenceState& st) {
        if (!is_known_field_type(expected) || id >= mod.nodes.size()) return;
        NodeView nv(&mod, id);
        const OpId op = nv.op();

        if (op == ops.lens_ctx_get) {
            if (const AttrEntry* pa = nv.find_attr_hashed(kHashPath, "path");
                pa && pa->value.type_id() == kTypeString) {
                record_ctx_type(pa->value.as_string_view(), expected, st);
            }
            return;
        }
        if (op == ops.lens_get || op == ops.active_old_get || op == ops.active_new_get) {
            if (const AttrEntry* pa = nv.find_attr_hashed(kHashPath, "path");
                pa && pa->value.type_id() == kTypeString) {
                const BufView v = (op == ops.active_old_get)
                                      ? BufView::In
                                      : ((op == ops.active_new_get) ? BufView::Out : default_view);
                record_field_type(v, pa->value.as_string_view(), expected, st);
            }
            return;
        }
        if (op == ops.ctrl_var) {
            if (const AttrEntry* na = nv.find_attr_hashed(kHashName, "name");
                na && na->value.type_id() == kTypeString) {
                if (na->value.as_string_view() == "$result") {
                    if (expected != kTypeBool) {
                        record_conflict("Conflicting inferred sort for '$result'");
                    }
                    return;
                }
                auto it = st.local_types.find(na->value.as_string_view());
                if (it == st.local_types.end() || !is_known_field_type(it->second)) {
                    st.local_types.insert_or_assign(std::string(na->value.as_string_view()),
                                                    expected);
                    st.changed = true;
                } else if (it->second != expected) {
                    record_conflict("Conflicting inferred sorts for local variable '" +
                                    std::string(na->value.as_string_view()) + "'");
                }
            }
            return;
        }
        if (op == ops.ite) {
            const auto ch = nv.children();
            if (ch.size() >= 3) {
                propagate_expected_type(mod, ch[1], expected, ops, default_view, st);
                propagate_expected_type(mod, ch[2], expected, ops, default_view, st);
            }
            return;
        }
        const TypeId actual = infer_expr_type(mod, id, ops, default_view, st);
        if (is_known_field_type(actual) && actual != expected) {
            record_conflict("Incompatible expression sorts in symbolic lowering");
        }
    }

    void scan_node_for_types(const AstModule& mod,
                             NodeId id,
                             const CachedOps& ops,
                             BufView default_view,
                             InferenceState& st) {
        if (id >= mod.nodes.size()) return;
        NodeView nv(&mod, id);
        const OpId op = nv.op();
        const auto ch = nv.children();

        if (op == ops.ctrl_seq) {
            auto saved_locals = st.local_types;
            for (NodeId cid : ch) {
                scan_node_for_types(mod, cid, ops, default_view, st);
            }
            st.local_types = std::move(saved_locals);
            return;
        }

        if (op == ops.ctrl_if) {
            if (!ch.empty()) {
                scan_node_for_types(mod, ch[0], ops, default_view, st);
                const TypeId ct = infer_expr_type(mod, ch[0], ops, default_view, st);
                if (!is_known_field_type(ct)) {
                    propagate_expected_type(mod, ch[0], kTypeBool, ops, default_view, st);
                } else if (ct != kTypeBool) {
                    record_conflict("Non-boolean condition in core.control.if");
                }
            }
            auto saved_locals = st.local_types;
            if (ch.size() >= 2) {
                scan_node_for_types(mod, ch[1], ops, default_view, st);
                st.local_types = saved_locals;
            }
            if (ch.size() >= 3) {
                scan_node_for_types(mod, ch[2], ops, default_view, st);
                st.local_types = saved_locals;
            }
            return;
        }

        if (op == ops.lens_ctx_get) {
            if (const AttrEntry* pa = nv.find_attr_hashed(kHashPath, "path");
                pa && pa->value.type_id() == kTypeString) {
                touched_ctx.emplace(pa->value.as_string_view());
            }
            return;
        }

        if (op == ops.lens_get || op == ops.lens_has || op == ops.active_old_get ||
            op == ops.active_old_has || op == ops.active_new_get || op == ops.active_new_has) {
            if (const AttrEntry* pa = nv.find_attr_hashed(kHashPath, "path");
                pa && pa->value.type_id() == kTypeString) {
                field_universe.emplace(pa->value.as_string_view());
                touched_fields.emplace(pa->value.as_string_view());
            }
            return;
        }

        if (op == ops.lens_copy_all_except) {
            if (const AttrEntry* ka = nv.find_attr_hashed(kHashKeys, "keys");
                ka && ka->value.is_list() && ka->value.as_list()) {
                for (const Value& ex : *ka->value.as_list()) {
                    if (ex.type_id() == kTypeString) {
                        field_universe.emplace(ex.as_string_view());
                    }
                }
            }
            return;
        }

        if (op == ops.lens_set || op == ops.lens_set_if_missing || op == ops.lens_mask) {
            if (const AttrEntry* ka = nv.find_attr_hashed(kHashKey, "key");
                ka && ka->value.type_id() == kTypeString) {
                const std::string_view key = ka->value.as_string_view();
                field_universe.emplace(key);
                if (!ch.empty()) {
                    scan_node_for_types(mod, ch[0], ops, default_view, st);
                    const TypeId val_t = infer_expr_type(mod, ch[0], ops, default_view, st);
                    auto it = out_field_types.find(key);
                    const TypeId key_t = (it != out_field_types.end()) ? it->second : kTypeAny;
                    if (is_known_field_type(key_t) && !is_known_field_type(val_t)) {
                        propagate_expected_type(mod, ch[0], key_t, ops, default_view, st);
                    } else if (is_known_field_type(val_t) && !is_known_field_type(key_t)) {
                        record_field_type(BufView::Out, key, val_t, st);
                    } else if (is_known_field_type(key_t) && is_known_field_type(val_t) &&
                               key_t != val_t) {
                        record_conflict("Conflicting sort written to output field '" +
                                        std::string(key) + "'");
                    }
                }
            }
            return;
        }

        if (op == ops.lens_drop) {
            if (const AttrEntry* ka = nv.find_attr_hashed(kHashKey, "key");
                ka && ka->value.type_id() == kTypeString) {
                field_universe.emplace(ka->value.as_string_view());
            }
            return;
        }

        if (op == ops.lens_copy_field) {
            if (const AttrEntry* sa = nv.find_attr_hashed(kHashSrc, "src");
                sa && sa->value.type_id() == kTypeString) {
                const std::string_view src = sa->value.as_string_view();
                const AttrEntry* da = nv.find_attr_hashed(kHashDst, "dst");
                const std::string_view dst =
                    (da && da->value.type_id() == kTypeString && !da->value.as_string_view().empty())
                        ? da->value.as_string_view()
                        : path_leaf_segment(src);
                field_universe.emplace(src);
                field_universe.emplace(dst);
                TypeId st_t = kTypeAny;
                if (auto it = in_field_types.find(src); it != in_field_types.end()) st_t = it->second;
                TypeId dt_t = kTypeAny;
                if (auto it = out_field_types.find(dst); it != out_field_types.end()) dt_t = it->second;
                if (is_known_field_type(st_t) && !is_known_field_type(dt_t)) {
                    record_field_type(BufView::Out, dst, st_t, st);
                } else if (is_known_field_type(dt_t) && !is_known_field_type(st_t)) {
                    record_field_type(BufView::In, src, dt_t, st);
                } else if (is_known_field_type(st_t) && is_known_field_type(dt_t) && st_t != dt_t) {
                    record_conflict("Conflicting sorts across copy_field '" + std::string(src) +
                                    "' -> '" + std::string(dst) + "'");
                }
            }
            return;
        }

        if (op == ops.lens_rename) {
            const AttrEntry* fa = nv.find_attr_hashed(kHashFrom, "from");
            const AttrEntry* ta = nv.find_attr_hashed(kHashTo, "to");
            if (fa && ta && fa->value.type_id() == kTypeString && ta->value.type_id() == kTypeString) {
                const std::string_view from = fa->value.as_string_view();
                const std::string_view to = ta->value.as_string_view();
                field_universe.emplace(from);
                field_universe.emplace(to);
                TypeId ft = kTypeAny;
                if (auto it = out_field_types.find(from); it != out_field_types.end()) ft = it->second;
                TypeId tt = kTypeAny;
                if (auto it = out_field_types.find(to); it != out_field_types.end()) tt = it->second;
                if (is_known_field_type(ft) && !is_known_field_type(tt)) {
                    record_field_type(BufView::Out, to, ft, st);
                } else if (is_known_field_type(tt) && !is_known_field_type(ft)) {
                    record_field_type(BufView::Out, from, tt, st);
                } else if (is_known_field_type(ft) && is_known_field_type(tt) && ft != tt) {
                    record_conflict("Conflicting sorts across rename '" + std::string(from) +
                                    "' -> '" + std::string(to) + "'");
                }
            }
            return;
        }

        if (op == ops.ctrl_let) {
            if (!ch.empty()) {
                scan_node_for_types(mod, ch[0], ops, default_view, st);
                if (const AttrEntry* na = nv.find_attr_hashed(kHashName, "name");
                    na && na->value.type_id() == kTypeString) {
                    const std::string_view vname = na->value.as_string_view();
                    const TypeId init_t = infer_expr_type(mod, ch[0], ops, default_view, st);
                    auto it = st.local_types.find(vname);
                    if (is_known_field_type(init_t)) {
                        if (it == st.local_types.end() || !is_known_field_type(it->second)) {
                            st.local_types.insert_or_assign(std::string(vname), init_t);
                            st.changed = true;
                        } else if (it->second != init_t) {
                            record_conflict("Conflicting inferred sorts for local '" +
                                            std::string(vname) + "'");
                        }
                    } else if (it != st.local_types.end() && is_known_field_type(it->second)) {
                        propagate_expected_type(mod, ch[0], it->second, ops, default_view, st);
                    }
                }
            }
            return;
        }

        for (NodeId cid : ch) {
            scan_node_for_types(mod, cid, ops, default_view, st);
        }

        if (op == ops.eq || op == ops.neq || op == ops.lt || op == ops.lte ||
            op == ops.gt || op == ops.gte) {
            if (ch.size() >= 2) {
                const TypeId t0 = infer_expr_type(mod, ch[0], ops, default_view, st);
                const TypeId t1 = infer_expr_type(mod, ch[1], ops, default_view, st);
                if (is_known_field_type(t0) && !is_known_field_type(t1)) {
                    propagate_expected_type(mod, ch[1], t0, ops, default_view, st);
                } else if (is_known_field_type(t1) && !is_known_field_type(t0)) {
                    propagate_expected_type(mod, ch[0], t1, ops, default_view, st);
                } else if (is_known_field_type(t0) && is_known_field_type(t1) && t0 != t1) {
                    record_conflict("Conflicting operand sorts in comparison");
                }
            }
            return;
        }

        if (op == ops.between && ch.size() >= 3) {
            TypeId found = kTypeAny;
            for (size_t i = 0; i < 3; ++i) {
                const TypeId t = infer_expr_type(mod, ch[i], ops, default_view, st);
                if (is_known_field_type(t)) {
                    if (!is_known_field_type(found)) {
                        found = t;
                    } else if (found != t) {
                        record_conflict("Conflicting operand sorts in core.cmp.between");
                    }
                }
            }
            if (is_known_field_type(found)) {
                for (size_t i = 0; i < 3; ++i) {
                    propagate_expected_type(mod, ch[i], found, ops, default_view, st);
                }
            }
            return;
        }

        if (op == ops.prefix && ch.size() >= 2) {
            propagate_expected_type(mod, ch[0], kTypeString, ops, default_view, st);
            propagate_expected_type(mod, ch[1], kTypeString, ops, default_view, st);
            return;
        }

        if (op == ops.cmp_in && !ch.empty()) {
            const Value* list_val = nullptr;
            if (const AttrEntry* sa = nv.find_attr_hashed(kHashSet, "set");
                sa && sa->value.is_list()) {
                list_val = &sa->value;
            }
            if (!list_val && ch.size() >= 2 && ch[1] < mod.nodes.size()) {
                NodeView rhs(&mod, ch[1]);
                if (rhs.op() == ops.lit_list) {
                    if (const AttrEntry* va = rhs.find_attr_hashed(kHashValue, "value");
                        va && va->value.is_list()) {
                        list_val = &va->value;
                    }
                }
            }
            if (list_val && list_val->as_list() && !list_val->as_list()->empty()) {
                const TypeId elem_t = list_val->as_list()->front().type_id();
                for (const Value& ev : *list_val->as_list()) {
                    if (ev.type_id() != elem_t) {
                        record_conflict("Heterogeneous element sorts in core.cmp.in list");
                        break;
                    }
                }
                if (is_concrete_scalar_type(elem_t)) {
                    propagate_expected_type(mod, ch[0], elem_t, ops, default_view, st);
                }
            }
            return;
        }

        if (op == ops.add || op == ops.sub || op == ops.mul || op == ops.div || op == ops.neg) {
            TypeId num_t = kTypeAny;
            for (NodeId cid : ch) {
                const TypeId t = infer_expr_type(mod, cid, ops, default_view, st);
                if (is_known_field_type(t)) {
                    if (t != kTypeInt64 && t != kTypeFloat64) {
                        record_conflict("Non-numeric operand sort in arithmetic expression");
                    } else if (!is_known_field_type(num_t)) {
                        num_t = t;
                    } else if (num_t != t) {
                        record_conflict("Mixed int64/float64 operand sorts in arithmetic expression");
                    }
                }
            }
            if (!is_known_field_type(num_t)) {
                num_t = kTypeInt64;
            }
            for (NodeId cid : ch) {
                if (!is_known_field_type(infer_expr_type(mod, cid, ops, default_view, st))) {
                    propagate_expected_type(mod, cid, num_t, ops, default_view, st);
                }
            }
            return;
        }

        if (op == ops.all_of || op == ops.any_of || op == ops.logic_not) {
            for (NodeId cid : ch) {
                const TypeId t = infer_expr_type(mod, cid, ops, default_view, st);
                if (!is_known_field_type(t)) {
                    propagate_expected_type(mod, cid, kTypeBool, ops, default_view, st);
                } else if (t != kTypeBool) {
                    record_conflict("Non-boolean operand sort in boolean logic expression");
                }
            }
            return;
        }

        if (op == ops.ite && !ch.empty()) {
            const TypeId ct = infer_expr_type(mod, ch[0], ops, default_view, st);
            if (!is_known_field_type(ct)) {
                propagate_expected_type(mod, ch[0], kTypeBool, ops, default_view, st);
            } else if (ct != kTypeBool) {
                record_conflict("Non-boolean condition in core.logic.ite");
            }
            if (ch.size() >= 3) {
                const TypeId t1 = infer_expr_type(mod, ch[1], ops, default_view, st);
                const TypeId t2 = infer_expr_type(mod, ch[2], ops, default_view, st);
                if (is_known_field_type(t1) && !is_known_field_type(t2)) {
                    propagate_expected_type(mod, ch[2], t1, ops, default_view, st);
                } else if (is_known_field_type(t2) && !is_known_field_type(t1)) {
                    propagate_expected_type(mod, ch[1], t2, ops, default_view, st);
                } else if (is_known_field_type(t1) && is_known_field_type(t2) && t1 != t2) {
                    record_conflict("Conflicting branch sorts in core.logic.ite");
                }
            }
        }
    }

    struct PrescanItem {
        const AstModule* mod = nullptr;
        const CachedOps* ops = nullptr;
        BufView view = BufView::In;
    };

    void prescan_batch(const std::vector<PrescanItem>& items) {
        for (int iter = 0; iter < 4; ++iter) {
            bool any_changed = false;
            for (const PrescanItem& item : items) {
                if (!item.mod || item.mod->roots.empty()) continue;
                InferenceState st;
                for (int inner = 0; inner < 4; ++inner) {
                    st.changed = false;
                    scan_node_for_types(*item.mod, item.mod->roots[0], *item.ops, item.view, st);
                    if (st.changed) {
                        any_changed = true;
                    } else {
                        break;
                    }
                }
            }
            if (!any_changed) break;
        }
    }
};

// ============================================================================
// SafetyInvariantSpec Decoding & Property Inlining Helper
// ============================================================================

[[nodiscard]] Result<AstModule> decode_invariant_ast_json(std::string_view json_str,
                                                          const Schema& schema,
                                                          std::string_view field_label) {
    auto make_err = [](ErrorCode code, std::string msg) {
        Diagnostic d;
        d.severity = Severity::Error;
        d.code = code;
        d.message = std::move(msg);
        return Result<AstModule>::failure(std::move(d));
    };

    if (json_str.empty()) {
        return make_err(ErrorCode::WireDecodeError,
                        "SafetyInvariantSpec " + std::string(field_label) + " is empty");
    }

    Buffer staged;
    try {
        lite3cpp::lite3_json::from_json_into(json_str, staged);
        if (!is_valid_object_view(staged.view())) {
            return make_err(ErrorCode::WireDecodeError,
                            "SafetyInvariantSpec " + std::string(field_label) +
                                " root must be a JSON object");
        }
        // Allow bare node object {"op": ...} by wrapping into {"roots": [...]}
        if (staged.get_type_noexcept(0, kKeyRoots) == Type::Invalid &&
            staged.get_type_noexcept(0, kKeyOp) == Type::String) {
            std::string wrapped;
            wrapped.reserve(json_str.size() + 16);
            wrapped.append("{\"roots\":[");
            wrapped.append(json_str);
            wrapped.append("]}");
            staged.clear();
            lite3cpp::lite3_json::from_json_into(wrapped, staged);
        }
        if (staged.get_type_noexcept(0, kKeyVersion) == Type::Invalid) {
            staged.set_i64(0, kKeyVersion, 1);
        }
        if (staged.get_type_noexcept(0, kKeySchemaFingerprint) == Type::Invalid) {
            staged.set_str(0, kKeySchemaFingerprint, format_fingerprint_hex(schema.fingerprint()));
        }
        if (staged.get_type_noexcept(0, kKeyDialects) == Type::Invalid) {
            const size_t d_arr = staged.set_arr(0, kKeyDialects);
            for (const DialectInfo& d : schema.dialects()) {
                staged.arr_append_str(d_arr, d.name + "@" + std::to_string(d.version));
            }
        }
    } catch (const lite3cpp::exception& e) {
        return make_err(ErrorCode::WireDecodeError,
                        "SafetyInvariantSpec " + std::string(field_label) +
                            " JSON parse error: " + e.what());
    } catch (const std::exception& e) {
        return make_err(ErrorCode::WireDecodeError,
                        "SafetyInvariantSpec " + std::string(field_label) +
                            " parse error: " + e.what());
    }

    DecodeOptions dopts;
    dopts.verify_fingerprint = true;
    dopts.validate_on_decode = true;
    dopts.record_spans = false;

    auto dec = decode_lite3(staged, schema, dopts);
    if (!dec.ok()) {
        return Result<AstModule>::failure(dec.diagnostics());
    }
    const AstModule& mod = dec.value();
    if (mod.roots.size() != 1) {
        return make_err(ErrorCode::ArityMismatch,
                        "SafetyInvariantSpec " + std::string(field_label) +
                            " must have exactly 1 root, got " + std::to_string(mod.roots.size()));
    }
    const NodeId rid = mod.roots[0];
    if (rid >= mod.nodes.size()) {
        return make_err(ErrorCode::InvalidNodeId,
                        "SafetyInvariantSpec " + std::string(field_label) + " has invalid root id");
    }
    const Node& root = mod.nodes[rid];
    if (root.category != NodeCategory::Expr) {
        return make_err(ErrorCode::CategoryMismatch,
                        "SafetyInvariantSpec " + std::string(field_label) +
                            " root must be an Expr");
    }
    if (!Validator::is_type_compatible(root.resolved_type, kTypeBool)) {
        return make_err(ErrorCode::TypeMismatch,
                        "SafetyInvariantSpec " + std::string(field_label) +
                            " root must be boolean-compatible, got " +
                            std::string(schema.type_name(root.resolved_type)));
    }
    return dec;
}

struct DecodedInvariant {
    std::string check_name;
    std::optional<AstModule> pre_mod;
    AstModule prop_mod;
    bool is_transition = false;
};

[[nodiscard]] std::optional<ProofCheckResult> decode_and_inline_invariant(
    const SafetyInvariantSpec& spec,
    size_t idx,
    const Schema& schema,
    const CachedOps& ops,
    const ActiveType* prop_source_type,
    std::chrono::steady_clock::time_point start_time,
    std::optional<DecodedInvariant>& out) {
    const std::string check_name =
        !spec.name.empty() ? spec.name : ("safety_invariant_" + std::to_string(idx));

    auto make_unknown = [&](std::string msg) {
        return ProofCheckResult{
            check_name,
            ProofCheckStatus::Unknown,
            elapsed_ms_since(start_time),
            std::move(msg),
            "",
        };
    };

    if (spec.property_ast_json.empty()) {
        return make_unknown("SafetyInvariantSpec missing required property_ast_json");
    }

    auto prop_dec = decode_invariant_ast_json(spec.property_ast_json, schema, "property_ast_json");
    if (!prop_dec.ok()) {
        return make_unknown("Failed to decode property_ast_json: " +
                            format_diagnostics(prop_dec.diagnostics()));
    }

    std::optional<AstModule> pre_mod;
    if (!spec.precondition_ast_json.empty()) {
        auto pre_dec =
            decode_invariant_ast_json(spec.precondition_ast_json, schema, "precondition_ast_json");
        if (!pre_dec.ok()) {
            return make_unknown("Failed to decode precondition_ast_json: " +
                                format_diagnostics(pre_dec.diagnostics()));
        }
        pre_mod.emplace(std::move(pre_dec.value()));
    }

    bool is_transition = ast_uses_transition_ops(prop_dec.value(), ops) ||
                         (pre_mod.has_value() && ast_uses_transition_ops(*pre_mod, ops));

    AstModule prop_mod = std::move(prop_dec.value());
    if (prop_source_type != nullptr) {
        const auto prop_map = build_prop_map(*prop_source_type);

        auto revalidate_bool = [&](AstModule& mod, std::string_view label) -> std::optional<std::string> {
            ValidationResult vr = Validator::validate(mod, schema);
            if (!vr.ok()) {
                return "Post-inlining validation failed for " + std::string(label) + ": " +
                       format_diagnostics(vr.diagnostics);
            }
            if (mod.roots.size() != 1 || mod.roots[0] >= mod.nodes.size()) {
                return "Invalid root after property inlining in " + std::string(label);
            }
            const Node& root = mod.nodes[mod.roots[0]];
            if (root.category != NodeCategory::Expr ||
                !Validator::is_type_compatible(root.resolved_type, kTypeBool)) {
                return "SafetyInvariantSpec " + std::string(label) +
                       " must remain boolean Expr after property inlining";
            }
            return std::nullopt;
        };

        auto pi = inline_active_properties(prop_mod, schema, prop_map);
        if (!pi.ok()) {
            return make_unknown("Failed to inline ActiveType properties in property_ast_json: " +
                                format_diagnostics(pi.diagnostics()));
        }
        prop_mod = std::move(pi.value());
        if (auto err = revalidate_bool(prop_mod, "property_ast_json")) {
            return make_unknown(std::move(*err));
        }

        if (pre_mod.has_value()) {
            auto pri = inline_active_properties(*pre_mod, schema, prop_map);
            if (!pri.ok()) {
                return make_unknown(
                    "Failed to inline ActiveType properties in precondition_ast_json: " +
                    format_diagnostics(pri.diagnostics()));
            }
            pre_mod.emplace(std::move(pri.value()));
            if (auto err = revalidate_bool(*pre_mod, "precondition_ast_json")) {
                return make_unknown(std::move(*err));
            }
        }
    }

    is_transition = is_transition || ast_uses_transition_ops(prop_mod, ops) ||
                    (pre_mod.has_value() && ast_uses_transition_ops(*pre_mod, ops));

    out.emplace(DecodedInvariant{check_name, std::move(pre_mod), std::move(prop_mod), is_transition});
    return std::nullopt;
}

// ============================================================================
// Shared Symbolic Execution Engine (Predicates + Lenses)
// ============================================================================

struct SymbolicField {
    z3::expr has;
    z3::expr val;
};

using SymbolicStateMap = std::map<std::string, SymbolicField, std::less<>>;

[[nodiscard]] std::optional<std::pair<z3::expr, z3::expr>> align_ite_branches(
    z3::context& ctx,
    const z3::expr& a,
    const z3::expr& b) {
    if (Z3_is_eq_sort(ctx, a.get_sort(), b.get_sort())) {
        return std::make_pair(a, b);
    }
    return std::nullopt;
}

[[nodiscard]] bool key_excluded(std::string_view key, const ValueList& excluded) noexcept {
    if (!excluded) {
        return false;
    }
    for (const Value& ex : *excluded) {
        if (ex.type_id() != kTypeString) {
            continue;
        }
        const std::string_view ex_sv = ex.as_string_view();
        if (ex_sv.find('.') != std::string_view::npos) {
            continue;
        }
        if (key == ex_sv) {
            return true;
        }
        if (key.size() > ex_sv.size() && key.starts_with(ex_sv) && key[ex_sv.size()] == '.') {
            return true;
        }
    }
    return false;
}

void erase_key_and_children(SymbolicStateMap& state, std::string_view key) {
    auto it = state.find(key);
    if (it != state.end()) {
        state.erase(it);
    }
    std::string prefix(key);
    prefix.push_back('.');
    for (auto cur = state.lower_bound(prefix); cur != state.end();) {
        if (cur->first.starts_with(prefix)) {
            cur = state.erase(cur);
        } else {
            break;
        }
    }
}

struct SymbolicLensPredModel {
    z3::context& zctx;
    const Schema& cand_schema;
    const Schema& inv_schema;
    CachedOps cand_ops;
    CachedOps inv_ops;
    smt::Z3LoweringContext lctx_cand;
    smt::Z3LoweringContext lctx_inv;

    z3::sort bytes_sort;
    z3::sort map_sort;
    z3::sort list_sort;

    BufView active_view = BufView::In;
    AstTypePrescanner scanner;
    std::set<std::string, std::less<>> required_in_fields;

    std::map<std::string, z3::expr, std::less<>> all_vars;
    std::map<std::string, bool, std::less<>> local_non_null;
    uint32_t fresh_counter = 0;

    bool exact = true;
    std::string inexact_reason;

    SymbolicLensPredModel(z3::context& ctx,
                          const Schema& c_schema,
                          const Schema& i_schema,
                          const ActiveType* target_at)
        : zctx(ctx),
          cand_schema(c_schema),
          inv_schema(i_schema),
          cand_ops(c_schema),
          inv_ops(i_schema),
          lctx_cand(ctx, c_schema),
          lctx_inv(ctx, i_schema),
          bytes_sort(ctx.uninterpreted_sort("DendronBytes")),
          map_sort(ctx.uninterpreted_sort("DendronMap")),
          list_sort(ctx.uninterpreted_sort("DendronList")) {
        scanner.seed_from_active_type(target_at, /*seed_out=*/false);
        if (target_at != nullptr) {
            for (const FieldSpec& fs : target_at->flattened_def().fields) {
                if (fs.required) {
                    required_in_fields.insert(fs.name);
                }
            }
        }
        install_dialect_lowerer(lctx_cand, cand_ops);
        install_dialect_lowerer(lctx_inv, inv_ops);
    }

    void mark_inexact(std::string reason) {
        exact = false;
        if (inexact_reason.empty()) {
            inexact_reason = std::move(reason);
        }
    }

    void prescan_batch(const std::vector<AstTypePrescanner::PrescanItem>& items) {
        scanner.prescan_batch(items);
        if (scanner.has_conflict) {
            mark_inexact(scanner.conflict_reason);
        }
    }

    [[nodiscard]] bool has_child_keys_in_universe(std::string_view key) const {
        std::string prefix(key);
        prefix.push_back('.');
        auto it = scanner.field_universe.lower_bound(prefix);
        return it != scanner.field_universe.end() && it->starts_with(prefix);
    }

    [[nodiscard]] bool expr_matches_type(const z3::expr& e, TypeId t) const {
        switch (t) {
            case kTypeBool:    return e.is_bool();
            case kTypeInt64:   return e.is_int();
            case kTypeFloat64: return e.is_real();
            case kTypeString:  return is_string_expr(e);
            case kTypeBytes:   return Z3_is_eq_sort(zctx, e.get_sort(), bytes_sort);
            case kTypeMap:     return Z3_is_eq_sort(zctx, e.get_sort(), map_sort);
            case kTypeList:    return Z3_is_eq_sort(zctx, e.get_sort(), list_sort);
            default:           return e.is_int();
        }
    }

    [[nodiscard]] TypeId type_from_z3_expr(const z3::expr& e) const {
        if (e.is_bool()) return kTypeBool;
        if (e.is_int()) return kTypeInt64;
        if (e.is_real()) return kTypeFloat64;
        if (is_string_expr(e)) return kTypeString;
        if (Z3_is_eq_sort(zctx, e.get_sort(), bytes_sort)) return kTypeBytes;
        if (Z3_is_eq_sort(zctx, e.get_sort(), map_sort)) return kTypeMap;
        if (Z3_is_eq_sort(zctx, e.get_sort(), list_sort)) return kTypeList;
        return kTypeInt64;
    }

    [[nodiscard]] std::string_view prefix_for(BufView v) const noexcept {
        return v == BufView::In ? "in" : "out";
    }

    [[nodiscard]] TypeId lookup_field_type(BufView v, std::string_view name) const {
        const auto& primary = (v == BufView::Out) ? scanner.out_field_types : scanner.in_field_types;
        if (auto it = primary.find(name); it != primary.end() && is_known_field_type(it->second)) {
            return it->second;
        }
        const auto& secondary = (v == BufView::Out) ? scanner.in_field_types : scanner.out_field_types;
        if (auto it = secondary.find(name);
            it != secondary.end() && is_known_field_type(it->second)) {
            return it->second;
        }
        return kTypeInt64;
    }

    [[nodiscard]] TypeId lookup_ctx_type(std::string_view name) const {
        if (auto it = scanner.ctx_types.find(name);
            it != scanner.ctx_types.end() && is_known_field_type(it->second)) {
            return it->second;
        }
        return kTypeInt64;
    }

    [[nodiscard]] z3::expr get_or_create_var(std::string_view full_name, TypeId type) {
        auto it = all_vars.find(full_name);
        if (it != all_vars.end()) {
            if (expr_matches_type(it->second, type)) {
                return it->second;
            }
            mark_inexact("Conflicting Z3 sorts for symbolic variable '" + std::string(full_name) +
                         "'");
            return it->second;
        }
        std::string key(full_name);
        z3::expr v = [&]() -> z3::expr {
            switch (type) {
                case kTypeBool:    return zctx.bool_const(key.c_str());
                case kTypeInt64:   return zctx.int_const(key.c_str());
                case kTypeFloat64: return zctx.real_const(key.c_str());
                case kTypeString:  return zctx.string_const(key.c_str());
                case kTypeBytes:   return zctx.constant(key.c_str(), bytes_sort);
                case kTypeMap:     return zctx.constant(key.c_str(), map_sort);
                case kTypeList:    return zctx.constant(key.c_str(), list_sort);
                default:           return zctx.int_const(key.c_str());
            }
        }();
        all_vars.insert_or_assign(std::move(key), v);
        return v;
    }

    [[nodiscard]] z3::expr get_state_field_var(BufView view,
                                               std::string_view name,
                                               std::optional<TypeId> explicit_type = std::nullopt) {
        scanner.field_universe.emplace(name);
        std::string full;
        full.reserve(name.size() + 6);
        full.append(prefix_for(view));
        full.push_back('.');
        full.append(name);
        if (!explicit_type.has_value()) {
            if (auto it = all_vars.find(full); it != all_vars.end()) {
                return it->second;
            }
        }
        const TypeId t = explicit_type.value_or(lookup_field_type(view, name));
        return get_or_create_var(full, t);
    }

    [[nodiscard]] z3::expr get_state_has_var(BufView view, std::string_view name) {
        scanner.field_universe.emplace(name);
        std::string full;
        full.reserve(name.size() + 10);
        full.append(prefix_for(view));
        full.append(".has.");
        full.append(name);
        return get_or_create_var(full, kTypeBool);
    }

    [[nodiscard]] z3::expr get_ctx_var(std::string_view name, TypeId type) {
        std::string full("ctx.");
        full.append(name);
        if (type == kTypeAny) {
            if (auto it = all_vars.find(full); it != all_vars.end()) {
                return it->second;
            }
            return get_or_create_var(full, lookup_ctx_type(name));
        }
        if (auto it = all_vars.find(full); it != all_vars.end()) {
            if (expr_matches_type(it->second, type)) {
                return it->second;
            }
            mark_inexact("Conflicting Z3 sorts for context variable '" + full + "'");
            return it->second;
        }
        if (is_known_field_type(type)) {
            scanner.ctx_types.insert_or_assign(std::string(name), type);
        }
        return get_or_create_var(full, type);
    }

    void install_dialect_lowerer(smt::Z3LoweringContext& lctx, const CachedOps& ops) {
        lctx.set_dialect_lowerer(
            [this, &ops](smt::Z3LoweringContext&, NodeView node) -> std::optional<smt::LowerResult> {
                const OpId op = node.op();
                if (op != ops.lens_get && op != ops.lens_has && op != ops.lens_ctx_get &&
                    op != ops.active_old_get && op != ops.active_old_has &&
                    op != ops.active_new_get && op != ops.active_new_has) {
                    return std::nullopt;
                }

                const AttrEntry* path_attr = node.find_attr_hashed(kHashPath, "path");
                if (!path_attr || path_attr->value.type_id() != kTypeString) {
                    return smt::LowerResult::failure(node.id(),
                                                     "active/lens op missing string 'path'");
                }
                const std::string_view path = path_attr->value.as_string_view();

                if (op == ops.lens_ctx_get) {
                    return smt::LowerResult::success(get_ctx_var(path, lookup_ctx_type(path)));
                }
                if (op == ops.active_old_get) {
                    return smt::LowerResult::success(get_state_field_var(BufView::In, path));
                }
                if (op == ops.active_old_has) {
                    return smt::LowerResult::success(get_state_has_var(BufView::In, path));
                }
                if (op == ops.active_new_get) {
                    return smt::LowerResult::success(get_state_field_var(BufView::Out, path));
                }
                if (op == ops.active_new_has) {
                    return smt::LowerResult::success(get_state_has_var(BufView::Out, path));
                }
                if (op == ops.lens_get) {
                    return smt::LowerResult::success(get_state_field_var(active_view, path));
                }
                return smt::LowerResult::success(get_state_has_var(active_view, path));
            });
    }

    // ------------------------------------------------------------------------
    // Expression Lowering & Provable Non-Null Check
    // ------------------------------------------------------------------------

    [[nodiscard]] smt::LowerResult lower_expr_checked(const AstModule& mod,
                                                      NodeId id,
                                                      const CachedOps& ops,
                                                      smt::Z3LoweringContext& lctx,
                                                      BufView view) {
        if (ast_contains_op(mod, id, ops.lit_null)) {
            mark_inexact("core.literal.null inside compound expression is not modeled soundly");
        }
        const BufView saved = active_view;
        active_view = view;
        struct Guard {
            BufView& slot;
            BufView prev;
            ~Guard() { slot = prev; }
        } guard{active_view, saved};

        smt::LowerResult r = lctx.lower_expr(mod, id);
        if (!r.ok()) {
            mark_inexact(r.error);
        } else if (r.has_uninterpreted || lctx.has_uninterpreted()) {
            mark_inexact("uninterpreted operation prevented a sound proof");
        }
        return r;
    }

    // Returns true ONLY when the expression is provably guaranteed to evaluate to a non-null
    // scalar/value at runtime (never Value::null()). Used by lens set/set_if_missing/mask to
    // prevent falsely treating Type::Null writes as absent fields.
    [[nodiscard]] bool expr_guaranteed_non_null(const AstModule& mod,
                                                NodeId id,
                                                const CachedOps& ops) const {
        if (id >= mod.nodes.size()) {
            return false;
        }
        NodeView nv(&mod, id);
        const OpId op = nv.op();

        if (op == ops.lit_null || op == ops.lens_ctx_get) {
            return false;
        }
        if (op == ops.lit_bool || op == ops.lit_i64 || op == ops.lit_f64 || op == ops.lit_str ||
            op == ops.all_of || op == ops.any_of || op == ops.logic_not || op == ops.eq ||
            op == ops.neq || op == ops.lt || op == ops.lte || op == ops.gt || op == ops.gte ||
            op == ops.cmp_in || op == ops.prefix || op == ops.between || op == ops.lens_has ||
            op == ops.active_old_has || op == ops.active_new_has) {
            return true;
        }
        if (op == ops.lens_get || op == ops.active_old_get) {
            const AttrEntry* pa = nv.find_attr_hashed(kHashPath, "path");
            if (!pa || pa->value.type_id() != kTypeString) {
                return false;
            }
            return required_in_fields.find(pa->value.as_string_view()) != required_in_fields.end();
        }
        if (op == ops.ctrl_var) {
            const AttrEntry* na = nv.find_attr_hashed(kHashName, "name");
            if (!na || na->value.type_id() != kTypeString) {
                return false;
            }
            if (auto it = local_non_null.find(na->value.as_string_view());
                it != local_non_null.end()) {
                return it->second;
            }
            return false;
        }
        if (op == ops.ite) {
            const auto ch = nv.children();
            return ch.size() >= 3 && expr_guaranteed_non_null(mod, ch[1], ops) &&
                   expr_guaranteed_non_null(mod, ch[2], ops);
        }
        if (op == ops.add || op == ops.sub || op == ops.mul || op == ops.div || op == ops.neg) {
            const auto ch = nv.children();
            if (ch.empty()) return false;
            for (NodeId cid : ch) {
                if (!expr_guaranteed_non_null(mod, cid, ops)) {
                    return false;
                }
            }
            return true;
        }
        return false;
    }

    // ------------------------------------------------------------------------
    // Optional Target ActiveType Shape Axioms on `in.*`
    // ------------------------------------------------------------------------

    void collect_target_shape_axioms(const ActiveType& type, z3::expr_vector& out) {
        for (const FieldSpec& fs : type.flattened_def().fields) {
            const TypeId eff_type = effective_field_type(fs);
            z3::expr has_e = get_state_has_var(BufView::In, fs.name);
            const std::optional<TypeId> explicit_type =
                is_known_field_type(eff_type) ? std::optional<TypeId>(eff_type) : std::nullopt;
            z3::expr val_e = get_state_field_var(BufView::In, fs.name, explicit_type);

            if (fs.required) {
                out.push_back(has_e);
            }

            if (!fs.enum_values.empty() && is_string_expr(val_e)) {
                z3::expr_vector disj(zctx);
                for (const std::string& allowed : fs.enum_values) {
                    disj.push_back(
                        val_e == zctx.string_val(allowed.data(), static_cast<unsigned>(allowed.size())));
                }
                out.push_back(z3::implies(has_e, z3::mk_or(disj)));
            }

            if (fs.min_i64.has_value()) {
                if (val_e.is_int()) {
                    out.push_back(
                        z3::implies(has_e, val_e >= zctx.int_val(static_cast<int64_t>(*fs.min_i64))));
                } else if (val_e.is_real()) {
                    out.push_back(z3::implies(
                        has_e, val_e >= z3::to_real(zctx.int_val(static_cast<int64_t>(*fs.min_i64)))));
                }
            }
            if (fs.max_i64.has_value()) {
                if (val_e.is_int()) {
                    out.push_back(
                        z3::implies(has_e, val_e <= zctx.int_val(static_cast<int64_t>(*fs.max_i64))));
                } else if (val_e.is_real()) {
                    out.push_back(z3::implies(
                        has_e, val_e <= z3::to_real(zctx.int_val(static_cast<int64_t>(*fs.max_i64)))));
                }
            }
            if (fs.min_f64.has_value()) {
                z3::expr lo = real_from_f64(zctx, *fs.min_f64);
                if (val_e.is_real()) {
                    out.push_back(z3::implies(has_e, val_e >= lo));
                } else if (val_e.is_int()) {
                    out.push_back(z3::implies(has_e, z3::to_real(val_e) >= lo));
                }
            }
            if (fs.max_f64.has_value()) {
                z3::expr hi = real_from_f64(zctx, *fs.max_f64);
                if (val_e.is_real()) {
                    out.push_back(z3::implies(has_e, val_e <= hi));
                } else if (val_e.is_int()) {
                    out.push_back(z3::implies(has_e, z3::to_real(val_e) <= hi));
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // Symbolic Lens Statement Execution (`in.*`, `ctx.*` -> `out_state`)
    // ------------------------------------------------------------------------

    void merge_field_into_state(SymbolicStateMap& state,
                                const std::string& dst,
                                const z3::expr& src_has,
                                const z3::expr& src_val,
                                std::string_view op_name) {
        auto it = state.find(dst);
        if (it == state.end()) {
            state.emplace(dst, SymbolicField{src_has, src_val});
            return;
        }
        auto aligned = align_ite_branches(zctx, src_val, it->second.val);
        if (!aligned) {
            mark_inexact("Incompatible sorts in " + std::string(op_name) + " for field '" + dst + "'");
            return;
        }
        z3::expr nh = src_has || it->second.has;
        z3::expr nv_expr = z3::ite(src_has, aligned->first, aligned->second);
        it->second = SymbolicField{std::move(nh), std::move(nv_expr)};
    }

    void exec_lens_stmt(const AstModule& mod, NodeId id, SymbolicStateMap& state) {
        if (id >= mod.nodes.size()) {
            mark_inexact("Invalid NodeId in lens statement");
            return;
        }
        NodeView nv(&mod, id);
        const OpId op = nv.op();
        const auto ch = nv.children();

        if (op == cand_ops.ctrl_seq) {
            auto saved_locals = lctx_cand.locals();
            auto saved_non_null = local_non_null;
            struct ScopeGuard {
                smt::Z3LoweringContext& ctx;
                std::map<std::string, bool, std::less<>>& nn_map;
                std::map<std::string, z3::expr, std::less<>> prev_locals;
                std::map<std::string, bool, std::less<>> prev_nn;
                ~ScopeGuard() {
                    ctx.set_locals(std::move(prev_locals));
                    nn_map = std::move(prev_nn);
                }
            } scope{lctx_cand, local_non_null, std::move(saved_locals), std::move(saved_non_null)};

            for (NodeId cid : ch) {
                exec_lens_stmt(mod, cid, state);
            }
            return;
        }

        if (op == cand_ops.ctrl_let) {
            const AttrEntry* na = nv.find_attr_hashed(kHashName, "name");
            if (!na || na->value.type_id() != kTypeString || ch.empty()) {
                mark_inexact("core.control.let missing 'name' or init expression");
                return;
            }
            auto r = lower_expr_checked(mod, ch[0], cand_ops, lctx_cand, BufView::In);
            if (!r.ok()) return;
            const bool nn = expr_guaranteed_non_null(mod, ch[0], cand_ops);
            std::string vname(na->value.as_string_view());
            lctx_cand.bind_local(vname, *r.expr);
            local_non_null.insert_or_assign(std::move(vname), nn);
            return;
        }

        if (op == cand_ops.ctrl_if) {
            if (ch.size() < 2) {
                mark_inexact("core.control.if requires cond and then children");
                return;
            }
            auto cr = lower_expr_checked(mod, ch[0], cand_ops, lctx_cand, BufView::In);
            if (!cr.ok()) return;
            z3::expr cond = smt::coerce_to_bool(zctx, *cr.expr);

            auto locals_before = lctx_cand.locals();
            auto non_null_before = local_non_null;

            SymbolicStateMap then_state = state;
            exec_lens_stmt(mod, ch[1], then_state);

            lctx_cand.set_locals(locals_before);
            local_non_null = non_null_before;

            SymbolicStateMap else_state = state;
            if (ch.size() >= 3) {
                exec_lens_stmt(mod, ch[2], else_state);
            }

            lctx_cand.set_locals(std::move(locals_before));
            local_non_null = std::move(non_null_before);

            SymbolicStateMap merged;
            std::set<std::string, std::less<>> all_keys;
            for (const auto& [k, _] : then_state) all_keys.insert(k);
            for (const auto& [k, _] : else_state) all_keys.insert(k);

            for (const std::string& k : all_keys) {
                auto it_t = then_state.find(k);
                auto it_e = else_state.find(k);
                if (it_t != then_state.end() && it_e != else_state.end()) {
                    z3::expr mh = z3::ite(cond, it_t->second.has, it_e->second.has);
                    auto aligned = align_ite_branches(zctx, it_t->second.val, it_e->second.val);
                    if (!aligned) {
                        mark_inexact("Incompatible value sorts across core.control.if branches for '" +
                                     k + "'");
                        continue;
                    }
                    z3::expr mv = z3::ite(cond, aligned->first, aligned->second);
                    merged.emplace(k, SymbolicField{std::move(mh), std::move(mv)});
                } else if (it_t != then_state.end()) {
                    z3::expr mh = cond && it_t->second.has;
                    merged.emplace(k, SymbolicField{std::move(mh), it_t->second.val});
                } else {
                    z3::expr mh = (!cond) && it_e->second.has;
                    merged.emplace(k, SymbolicField{std::move(mh), it_e->second.val});
                }
            }
            state = std::move(merged);
            return;
        }

        // Unmodeled loops / early exits / side-effecting control ops -> fail-closed Unknown
        if (op == cand_ops.ctrl_for_each ||
            (cand_ops.lens_for_each_field != kInvalidOp && op == cand_ops.lens_for_each_field)) {
            mark_inexact("unmodeled dynamic loop operation (for_each) prevented a sound proof");
            return;
        }
        if (op == cand_ops.ctrl_return || op == cand_ops.ctrl_break ||
            op == cand_ops.ctrl_halt || op == cand_ops.ctrl_delay) {
            mark_inexact("unmodeled control-flow operation prevented a sound proof");
            return;
        }

        if (op == cand_ops.lens_copy_all) {
            for (const std::string& k : scanner.field_universe) {
                z3::expr ih = get_state_has_var(BufView::In, k);
                z3::expr iv = get_state_field_var(BufView::In, k);
                merge_field_into_state(state, k, ih, iv, "lite3.lens.copy_all");
            }
            return;
        }

        if (op == cand_ops.lens_copy_all_except) {
            const AttrEntry* ka = nv.find_attr_hashed(kHashKeys, "keys");
            if (!ka || !ka->value.is_list()) {
                mark_inexact("lite3.lens.copy_all_except missing list 'keys'");
                return;
            }
            const ValueList& excluded = ka->value.as_list();
            for (const std::string& k : scanner.field_universe) {
                if (key_excluded(k, excluded)) {
                    continue;
                }
                z3::expr ih = get_state_has_var(BufView::In, k);
                z3::expr iv = get_state_field_var(BufView::In, k);
                merge_field_into_state(state, k, ih, iv, "lite3.lens.copy_all_except");
            }
            return;
        }

        if (op == cand_ops.lens_copy_field) {
            const AttrEntry* sa = nv.find_attr_hashed(kHashSrc, "src");
            if (!sa || sa->value.type_id() != kTypeString) {
                mark_inexact("lite3.lens.copy_field missing string 'src'");
                return;
            }
            const std::string_view src = sa->value.as_string_view();
            const AttrEntry* da = nv.find_attr_hashed(kHashDst, "dst");
            const std::string_view dst_sv =
                (da && da->value.type_id() == kTypeString && !da->value.as_string_view().empty())
                    ? da->value.as_string_view()
                    : path_leaf_segment(src);
            if (dst_sv.find('.') != std::string_view::npos ||
                has_child_keys_in_universe(src) ||
                has_child_keys_in_universe(dst_sv)) {
                mark_inexact("lite3.lens.copy_field with nested/dotted subtree is not modeled exactly");
                return;
            }
            z3::expr ih = get_state_has_var(BufView::In, src);
            z3::expr iv = get_state_field_var(BufView::In, src);
            merge_field_into_state(state, std::string(dst_sv), ih, iv, "lite3.lens.copy_field");
            return;
        }

        if (op == cand_ops.lens_set) {
            const AttrEntry* ka = nv.find_attr_hashed(kHashKey, "key");
            if (!ka || ka->value.type_id() != kTypeString || ch.empty()) {
                mark_inexact("lite3.lens.set missing 'key' or value expression");
                return;
            }
            const std::string_view key_sv = ka->value.as_string_view();
            if (key_sv.find('.') != std::string_view::npos) {
                mark_inexact("lite3.lens.set with dotted key is not modeled exactly");
                return;
            }
            // Runtime lite3.lens.set writes Type::Null (present=true) when RHS evaluates to null;
            // fail closed whenever RHS is not provably non-null.
            if (!expr_guaranteed_non_null(mod, ch[0], cand_ops)) {
                mark_inexact("lite3.lens.set RHS for key '" + std::string(key_sv) +
                             "' may evaluate to null (absent field/ctx) and is not modeled soundly");
                return;
            }
            auto r = lower_expr_checked(mod, ch[0], cand_ops, lctx_cand, BufView::In);
            if (!r.ok()) return;

            std::string key(key_sv);
            scanner.field_universe.insert(key);
            erase_key_and_children(state, key);
            state.emplace(std::move(key), SymbolicField{zctx.bool_val(true), *r.expr});
            return;
        }

        if (op == cand_ops.lens_set_if_missing) {
            const AttrEntry* ka = nv.find_attr_hashed(kHashKey, "key");
            if (!ka || ka->value.type_id() != kTypeString || ch.empty()) {
                mark_inexact("lite3.lens.set_if_missing missing 'key' or value expression");
                return;
            }
            const std::string_view key_sv = ka->value.as_string_view();
            if (key_sv.find('.') != std::string_view::npos || has_child_keys_in_universe(key_sv)) {
                mark_inexact("lite3.lens.set_if_missing with dotted/nested key is not modeled exactly");
                return;
            }
            if (!expr_guaranteed_non_null(mod, ch[0], cand_ops)) {
                mark_inexact("lite3.lens.set_if_missing RHS for key '" + std::string(key_sv) +
                             "' may evaluate to null (absent field/ctx) and is not modeled soundly");
                return;
            }
            auto r = lower_expr_checked(mod, ch[0], cand_ops, lctx_cand, BufView::In);
            if (!r.ok()) return;

            std::string key(key_sv);
            scanner.field_universe.insert(key);
            auto it = state.find(key);
            if (it == state.end()) {
                state.emplace(std::move(key), SymbolicField{zctx.bool_val(true), *r.expr});
            } else {
                auto aligned = align_ite_branches(zctx, it->second.val, *r.expr);
                if (!aligned) {
                    mark_inexact("Incompatible sorts in lite3.lens.set_if_missing for key '" + key +
                                 "'");
                    return;
                }
                z3::expr nv_expr = z3::ite(it->second.has, aligned->first, aligned->second);
                it->second = SymbolicField{zctx.bool_val(true), std::move(nv_expr)};
            }
            return;
        }

        if (op == cand_ops.lens_drop) {
            const AttrEntry* ka = nv.find_attr_hashed(kHashKey, "key");
            if (!ka || ka->value.type_id() != kTypeString) {
                mark_inexact("lite3.lens.drop missing string 'key'");
                return;
            }
            const std::string_view key_sv = ka->value.as_string_view();
            if (key_sv.find('.') != std::string_view::npos) {
                mark_inexact("lite3.lens.drop with dotted key is not modeled exactly");
                return;
            }
            erase_key_and_children(state, key_sv);
            return;
        }

        if (op == cand_ops.lens_mask) {
            const AttrEntry* ka = nv.find_attr_hashed(kHashKey, "key");
            if (!ka || ka->value.type_id() != kTypeString || ch.empty()) {
                mark_inexact("lite3.lens.mask missing 'key' or replacement expression");
                return;
            }
            const std::string_view key_sv = ka->value.as_string_view();
            if (key_sv.find('.') != std::string_view::npos || has_child_keys_in_universe(key_sv)) {
                mark_inexact("lite3.lens.mask with dotted/nested key is not modeled exactly");
                return;
            }
            auto it = state.find(key_sv);
            if (it == state.end()) {
                return;  // never fabricates missing fields
            }
            if (!expr_guaranteed_non_null(mod, ch[0], cand_ops)) {
                mark_inexact("lite3.lens.mask RHS for key '" + std::string(key_sv) +
                             "' may evaluate to null (absent field/ctx) and is not modeled soundly");
                return;
            }
            auto r = lower_expr_checked(mod, ch[0], cand_ops, lctx_cand, BufView::In);
            if (!r.ok()) return;

            // Runtime mask preserves presence (overwrites when present, never deletes key)
            z3::expr nh = it->second.has;
            if (auto aligned = align_ite_branches(zctx, *r.expr, it->second.val)) {
                z3::expr nv_expr = z3::ite(it->second.has, aligned->first, aligned->second);
                it->second = SymbolicField{std::move(nh), std::move(nv_expr)};
            } else {
                const std::string fresh_name =
                    "__absent_mask_" + std::to_string(fresh_counter++);
                z3::expr absent_val = zctx.constant(fresh_name.c_str(), r.expr->get_sort());
                z3::expr nv_expr = z3::ite(it->second.has, *r.expr, absent_val);
                it->second = SymbolicField{std::move(nh), std::move(nv_expr)};
            }
            return;
        }

        if (op == cand_ops.lens_rename) {
            const AttrEntry* fa = nv.find_attr_hashed(kHashFrom, "from");
            const AttrEntry* ta = nv.find_attr_hashed(kHashTo, "to");
            if (!fa || !ta || fa->value.type_id() != kTypeString || ta->value.type_id() != kTypeString) {
                mark_inexact("lite3.lens.rename missing 'from' or 'to'");
                return;
            }
            const std::string_view from = fa->value.as_string_view();
            const std::string_view to = ta->value.as_string_view();
            if (from == to) {
                return;
            }
            if (from.find('.') != std::string_view::npos || to.find('.') != std::string_view::npos ||
                has_child_keys_in_universe(from) || has_child_keys_in_universe(to)) {
                mark_inexact("lite3.lens.rename involving dotted/nested keys is not modeled exactly");
                return;
            }
            auto it_from = state.find(from);
            if (it_from == state.end()) {
                return;
            }
            SymbolicField moved = it_from->second;
            state.erase(it_from);
            merge_field_into_state(state, std::string(to), moved.has, moved.val, "lite3.lens.rename");
            return;
        }

        std::string op_name = (op < cand_schema.ops().size())
                                  ? cand_schema.op_def(op).name
                                  : ("op#" + std::to_string(op));
        mark_inexact("Unsupported statement op in Z3 lens execution: " + op_name);
    }

    void bind_out_state(const SymbolicStateMap& out_state, z3::solver& solver) {
        std::set<std::string, std::less<>> all_keys = scanner.field_universe;
        for (const auto& [k, _] : out_state) {
            all_keys.insert(k);
        }

        for (const std::string& k : all_keys) {
            z3::expr out_h = get_state_has_var(BufView::Out, k);
            auto it = out_state.find(k);
            if (it == out_state.end()) {
                solver.add(out_h == zctx.bool_val(false));
                continue;
            }
            solver.add(out_h == it->second.has);
            const TypeId vt = type_from_z3_expr(it->second.val);
            if (auto oit = scanner.out_field_types.find(k);
                oit != scanner.out_field_types.end() && is_known_field_type(oit->second) &&
                oit->second != vt) {
                mark_inexact("Conflicting sort between lens output and invariant for field '" + k +
                             "'");
                continue;
            }
            if (is_known_field_type(vt)) {
                scanner.out_field_types.insert_or_assign(k, vt);
            }
            z3::expr out_v = get_state_field_var(BufView::Out, k, vt);
            if (!Z3_is_eq_sort(zctx, out_v.get_sort(), it->second.val.get_sort())) {
                mark_inexact("Conflicting Z3 sort binding for output field '" + k + "'");
                continue;
            }
            solver.add(out_v == it->second.val);
        }
    }

    [[nodiscard]] std::string extract_witness_json(const z3::model& m, bool include_out) const {
        struct NsData {
            std::map<std::string, z3::expr, std::less<>> vals;
            std::map<std::string, bool, std::less<>> has;
        };

        NsData in_ns;
        NsData out_ns;
        NsData ctx_ns;

        for (const auto& [name, expr] : all_vars) {
            const std::string_view sv(name);
            z3::expr ev = m.eval(expr, true);
            if (sv.starts_with("in.has.")) {
                in_ns.has.insert_or_assign(std::string(sv.substr(7)), ev.is_true());
            } else if (sv.starts_with("in.")) {
                in_ns.vals.insert_or_assign(std::string(sv.substr(3)), ev);
            } else if (sv.starts_with("out.has.")) {
                out_ns.has.insert_or_assign(std::string(sv.substr(8)), ev.is_true());
            } else if (sv.starts_with("out.")) {
                out_ns.vals.insert_or_assign(std::string(sv.substr(4)), ev);
            } else if (sv.starts_with("ctx.")) {
                ctx_ns.vals.insert_or_assign(std::string(sv.substr(4)), ev);
            }
        }

        auto write_ns = [](JsonWriter& w, const NsData& ns) {
            w.ch('{');
            std::set<std::string, std::less<>> keys;
            for (const auto& [k, _] : ns.vals) keys.insert(k);
            for (const auto& [k, _] : ns.has) keys.insert(k);

            bool first = true;
            for (const std::string& k : keys) {
                const auto hit = ns.has.find(k);
                if (hit != ns.has.end() && !hit->second) {
                    continue;
                }
                if (!first) w.ch(',');
                first = false;
                w.key(k);
                const auto vit = ns.vals.find(k);
                if (vit == ns.vals.end()) {
                    w.boolean(true);
                } else {
                    write_z3_expr_json(w, vit->second);
                }
            }
            w.ch('}');
        };

        JsonWriter w(256);
        w.ch('{');
        w.key("in");
        write_ns(w, in_ns);
        if (include_out) {
            w.ch(',');
            w.key("out");
            write_ns(w, out_ns);
        }
        w.ch(',');
        w.key("ctx");
        write_ns(w, ctx_ns);
        w.ch('}');
        return std::move(w).finish();
    }
};

[[nodiscard]] std::optional<std::string> inline_target_active_invariants(
    const ActiveType& target_at,
    std::vector<AstModule>& out_invs) {
    const auto prop_map = build_prop_map(target_at);
    const Schema& at_schema = *target_at.schema();
    out_invs.reserve(target_at.flattened_def().invariants.size());
    for (const auto& [iname, ast] : target_at.flattened_def().invariants) {
        if (!ast) {
            return "Target ActiveType invariant '" + iname + "' has null AST";
        }
        auto inl = inline_active_properties(*ast, at_schema, prop_map);
        if (!inl.ok()) {
            return "Failed to inline target ActiveType invariant '" + iname +
                   "': " + format_diagnostics(inl.diagnostics());
        }
        out_invs.push_back(std::move(inl.value()));
    }
    return std::nullopt;
}

[[nodiscard]] bool z3_expr_matches_scalar_type(const z3::expr& e, TypeId t) {
    switch (t) {
        case kTypeBool:    return e.is_bool();
        case kTypeInt64:   return e.is_int();
        case kTypeFloat64: return e.is_real();
        case kTypeString:  return is_string_expr(e);
        default:           return true;
    }
}

// ============================================================================
// ActiveType Proof Result Adapter
// ============================================================================

[[nodiscard]] ProofCheckResult convert_active_proof_result(
    std::string check_name,
    const ActiveProofResult& apr,
    uint64_t elapsed_ms,
    const ActiveType& primary_type,
    const ActiveType* old_type_opt = nullptr) {
    ProofCheckResult r;
    r.name = std::move(check_name);
    r.elapsed_ms = elapsed_ms;
    r.detail = apr.message;

    switch (apr.status) {
        case ActiveProofStatus::Proven:
            r.status = apr.exact ? ProofCheckStatus::Proven : ProofCheckStatus::Unknown;
            break;
        case ActiveProofStatus::Counterexample:
            r.status = ProofCheckStatus::Counterexample;
            if (apr.counterexample.has_value() && !apr.counterexample->assignments.empty()) {
                r.witness_json = serialize_active_counterexample_json(
                    *apr.counterexample, primary_type, old_type_opt);
            } else {
                r.witness_json = make_reason_witness_json("unsatisfiable", apr.message);
            }
            break;
        case ActiveProofStatus::Unknown:
        case ActiveProofStatus::Error:
            r.status = ProofCheckStatus::Unknown;
            break;
    }
    return r;
}

}  // namespace

// ============================================================================
// 1. make_active_type_z3_hook
// ============================================================================

FormalVerifierHook make_active_type_z3_hook() {
    return [](const SynthesisProfile&,
              const CompiledArtifact& compiled,
              const std::vector<SafetyInvariantSpec>& safety_invariants,
              uint32_t timeout_ms,
              const ActiveTypeRegistry* active_type_registry,
              const ActiveType*) -> std::vector<ProofCheckResult> {
        return run_z3_hook_boundary("active_type_z3", [&](std::vector<ProofCheckResult>& checks) {
            if (!compiled.active_type) {
                checks.push_back(ProofCheckResult{
                    "active_type",
                    ProofCheckStatus::Unknown,
                    0,
                    "Compiled ActiveType artifact is missing",
                    "",
                });
                return;
            }

            const ActiveType& at = *compiled.active_type;
            const ActiveTypeVerifier verifier(timeout_ms);

            // 1. Satisfiability check
            {
                const auto t0 = std::chrono::steady_clock::now();
                const ActiveProofResult apr = verifier.check_satisfiable(at);
                checks.push_back(convert_active_proof_result(
                    "satisfiable", apr, elapsed_ms_since(t0), at));
            }

            // 2. Inductive invariant preservation for every declared method
            for (const ActiveMethodDef& method : at.flattened_def().methods) {
                const auto t0 = std::chrono::steady_clock::now();
                const ActiveProofResult apr =
                    verifier.prove_method_preserves_invariants(at, method.name);
                checks.push_back(convert_active_proof_result(
                    "method_preservation:" + method.name, apr, elapsed_ms_since(t0), at));
            }

            // 3. Migration soundness for every declared migration (fail-closed Unknown if unavailable)
            for (const auto& [from_ver, _] : at.flattened_def().migrations) {
                const std::string check_name = "migration_soundness:" + from_ver;
                if (active_type_registry == nullptr) {
                    checks.push_back(ProofCheckResult{
                        check_name,
                        ProofCheckStatus::Unknown,
                        0,
                        "Migration soundness from version '" + from_ver +
                            "' cannot be verified: active_type_registry is null",
                        "",
                    });
                    continue;
                }
                const std::shared_ptr<const ActiveType> v1 =
                    active_type_registry->find_by_name_version(at.name(), from_ver);
                if (!v1) {
                    checks.push_back(ProofCheckResult{
                        check_name,
                        ProofCheckStatus::Unknown,
                        0,
                        "Migration soundness from version '" + from_ver +
                            "' cannot be verified: source ActiveType '" + at.name() + "@" +
                            from_ver + "' not found in active_type_registry",
                        "",
                    });
                    continue;
                }
                const auto t0 = std::chrono::steady_clock::now();
                const ActiveProofResult apr = verifier.prove_migration_soundness(*v1, at);
                checks.push_back(convert_active_proof_result(
                    check_name,
                    apr,
                    elapsed_ms_since(t0),
                    at,
                    v1.get()));
            }

            if (safety_invariants.empty()) {
                return;
            }

            // 4. Caller-supplied SafetyInvariantSpec checks
            const std::shared_ptr<const Schema> active_schema =
                at.schema() ? at.schema() : default_active_schema();
            const CachedOps ops(*active_schema);

            // Collect declared field types and ctx paths already touched by ActiveType's own
            // invariants, transition guards, and properties (pure AST, no Z3 context).
            std::map<std::string, TypeId, std::less<>> declared_fields;
            for (const FieldSpec& fs : at.flattened_def().fields) {
                declared_fields.insert_or_assign(fs.name, effective_field_type(fs));
            }

            AstTypePrescanner at_ctx_scanner;
            at_ctx_scanner.seed_from_active_type(&at, /*seed_out=*/true);
            {
                std::vector<AstTypePrescanner::PrescanItem> at_items;
                for (const auto& [_, ast] : at.flattened_def().invariants) {
                    if (ast) at_items.push_back({ast.get(), &ops, BufView::In});
                }
                for (const auto& [_, ast] : at.flattened_def().transition_guards) {
                    if (ast) at_items.push_back({ast.get(), &ops, BufView::Out});
                }
                for (const auto& [_, ast] : at.flattened_def().properties) {
                    if (ast) at_items.push_back({ast.get(), &ops, BufView::In});
                }
                at_ctx_scanner.prescan_batch(at_items);
            }

            for (size_t i = 0; i < safety_invariants.size(); ++i) {
                const auto t0 = std::chrono::steady_clock::now();
                std::optional<DecodedInvariant> decoded;
                if (auto err_res = decode_and_inline_invariant(
                        safety_invariants[i], i, *active_schema, ops, &at, t0, decoded)) {
                    checks.push_back(std::move(*err_res));
                    continue;
                }

                // Pure-AST type prescan over pre_mod and prop_mod seeded with declared fields
                AstTypePrescanner inv_scanner;
                inv_scanner.seed_from_active_type(&at, /*seed_out=*/true);
                std::vector<AstTypePrescanner::PrescanItem> scan_items;
                if (decoded->pre_mod.has_value()) {
                    scan_items.push_back({&(*decoded->pre_mod), &ops, BufView::In});
                }
                scan_items.push_back(
                    {&decoded->prop_mod, &ops, decoded->is_transition ? BufView::Out : BufView::In});
                inv_scanner.prescan_batch(scan_items);

                if (inv_scanner.has_conflict) {
                    checks.push_back(ProofCheckResult{
                        decoded->check_name,
                        ProofCheckStatus::Unknown,
                        elapsed_ms_since(t0),
                        inv_scanner.conflict_reason,
                        "",
                    });
                    continue;
                }

                // Verify every referenced field is declared in ActiveType with a compatible sort
                std::string field_err;
                for (const std::string& fpath : inv_scanner.touched_fields) {
                    auto dit = declared_fields.find(fpath);
                    if (dit == declared_fields.end()) {
                        field_err = "SafetyInvariantSpec references undeclared ActiveType field '" +
                                    fpath + "'";
                        break;
                    }
                    if (dit->second == kTypeAny) {
                        auto check_inferred = [&](const std::map<std::string, TypeId, std::less<>>& m) {
                            if (auto it = m.find(fpath);
                                it != m.end() && is_known_field_type(it->second) &&
                                it->second != kTypeInt64) {
                                field_err = "SafetyInvariantSpec uses untyped ActiveType field '" +
                                            fpath + "' with non-int64 sort";
                            }
                        };
                        check_inferred(inv_scanner.in_field_types);
                        if (field_err.empty()) {
                            check_inferred(inv_scanner.out_field_types);
                        }
                        if (!field_err.empty()) {
                            break;
                        }
                    }
                }
                if (!field_err.empty()) {
                    checks.push_back(ProofCheckResult{
                        decoded->check_name,
                        ProofCheckStatus::Unknown,
                        elapsed_ms_since(t0),
                        std::move(field_err),
                        "",
                    });
                    continue;
                }

                const auto& inferred_ctx_types = inv_scanner.ctx_types;
                bool lowering_exact = true;
                std::string lowering_error;

                auto prop_fn = [&](SymbolicActiveEnv& env) -> z3::expr {
                    smt::Z3LoweringContext lctx(env.z3_ctx(), *active_schema);
                    bool use_new_default = false;

                    lctx.set_dialect_lowerer(
                        [&](smt::Z3LoweringContext&, NodeView node) -> std::optional<smt::LowerResult> {
                            const OpId op = node.op();
                            if (op != ops.lens_get && op != ops.lens_has &&
                                op != ops.lens_ctx_get && op != ops.active_old_get &&
                                op != ops.active_old_has && op != ops.active_new_get &&
                                op != ops.active_new_has) {
                                return std::nullopt;
                            }
                            const AttrEntry* pa = node.find_attr_hashed(kHashPath, "path");
                            if (!pa || pa->value.type_id() != kTypeString) {
                                return smt::LowerResult::failure(node.id(),
                                                                 "op missing string 'path'");
                            }
                            const std::string_view path = pa->value.as_string_view();
                            if (op == ops.lens_ctx_get) {
                                TypeId ct = kTypeAny;
                                if (auto it = inferred_ctx_types.find(path);
                                    it != inferred_ctx_types.end()) {
                                    ct = it->second;
                                }
                                // If ActiveType already touched ctx.<path>, verify sort compatibility
                                // via kTypeAny before using it (never overwrite with a decoupled const).
                                if (at_ctx_scanner.touched_ctx.find(path) !=
                                    at_ctx_scanner.touched_ctx.end()) {
                                    z3::expr existing = env.ctx_field(path, kTypeAny);
                                    if (is_known_field_type(ct) &&
                                        !z3_expr_matches_scalar_type(existing, ct)) {
                                        lowering_exact = false;
                                        lowering_error =
                                            "Conflicting sort for context field 'ctx." +
                                            std::string(path) +
                                            "' between ActiveType and SafetyInvariantSpec";
                                    }
                                    return smt::LowerResult::success(existing);
                                }
                                return smt::LowerResult::success(env.ctx_field(path, ct));
                            }
                            if (op == ops.active_old_get) {
                                return smt::LowerResult::success(env.old_field(path));
                            }
                            if (op == ops.active_old_has) {
                                return smt::LowerResult::success(env.old_has(path));
                            }
                            if (op == ops.active_new_get) {
                                return smt::LowerResult::success(env.new_field(path));
                            }
                            if (op == ops.active_new_has) {
                                return smt::LowerResult::success(env.new_has(path));
                            }
                            if (op == ops.lens_get) {
                                return smt::LowerResult::success(
                                    use_new_default ? env.new_field(path) : env.field(path));
                            }
                            return smt::LowerResult::success(
                                use_new_default ? env.new_has(path) : env.has_field(path));
                        });

                    auto lower_checked = [&](const AstModule& m,
                                             bool new_default) -> std::optional<z3::expr> {
                        if (ast_contains_op(m, m.roots[0], ops.lit_null)) {
                            lowering_exact = false;
                            lowering_error =
                                "core.literal.null in safety invariant is not modeled soundly";
                        }
                        use_new_default = new_default;
                        smt::LowerResult lr = lctx.lower_expr(m, m.roots[0]);
                        if (!lr.ok()) {
                            lowering_exact = false;
                            lowering_error = lr.error;
                            return std::nullopt;
                        }
                        if (lr.has_uninterpreted || lctx.has_uninterpreted()) {
                            lowering_exact = false;
                            lowering_error = "uninterpreted operation in safety invariant";
                        }
                        return smt::coerce_to_bool(env.z3_ctx(), *lr.expr);
                    };

                    std::optional<z3::expr> pre_expr;
                    if (decoded->pre_mod.has_value()) {
                        pre_expr = lower_checked(*decoded->pre_mod, /*new_default=*/false);
                        if (!pre_expr.has_value()) {
                            return env.z3_ctx().bool_val(true);
                        }
                    }

                    std::optional<z3::expr> goal_expr =
                        lower_checked(decoded->prop_mod, /*new_default=*/decoded->is_transition);
                    if (!goal_expr.has_value()) {
                        return env.z3_ctx().bool_val(true);
                    }

                    if (pre_expr.has_value()) {
                        return z3::implies(*pre_expr, *goal_expr);
                    }
                    return *goal_expr;
                };

                const ActiveProofResult apr =
                    decoded->is_transition ? verifier.prove_transition_property(at, prop_fn)
                                           : verifier.prove_invariant_implies(at, prop_fn);

                if (!lowering_exact) {
                    checks.push_back(ProofCheckResult{
                        decoded->check_name,
                        ProofCheckStatus::Unknown,
                        elapsed_ms_since(t0),
                        lowering_error.empty()
                            ? "Inexact safety invariant lowering prevented a sound proof"
                            : lowering_error,
                        "",
                    });
                } else {
                    checks.push_back(convert_active_proof_result(
                        decoded->check_name, apr, elapsed_ms_since(t0), at));
                }
            }
        });
    };
}

// ============================================================================
// 2. make_predicate_z3_hook
// ============================================================================

FormalVerifierHook make_predicate_z3_hook(bool check_satisfiable) {
    return [check_satisfiable](const SynthesisProfile& profile,
                               const CompiledArtifact& compiled,
                               const std::vector<SafetyInvariantSpec>& safety_invariants,
                               uint32_t timeout_ms,
                               const ActiveTypeRegistry*,
                               const ActiveType* target_active_type) -> std::vector<ProofCheckResult> {
        return run_z3_hook_boundary("predicate_z3", [&](std::vector<ProofCheckResult>& checks) {
            if (!compiled.ast || compiled.ast->roots.empty()) {
                checks.push_back(ProofCheckResult{
                    "predicate",
                    ProofCheckStatus::Unknown,
                    0,
                    "Compiled predicate AST is missing",
                    "",
                });
                return;
            }
            const std::shared_ptr<const Schema> cand_schema =
                profile.schema ? profile.schema : default_active_schema();
            const std::shared_ptr<const Schema> inv_schema =
                (target_active_type != nullptr && target_active_type->schema())
                    ? target_active_type->schema()
                    : default_active_schema();
            const CachedOps inv_ops(*inv_schema);

            std::optional<AstModule> pred_inlined_storage;
            const AstModule* pred_mod = compiled.ast.get();
            if (target_active_type != nullptr &&
                cand_schema->find_op("lite3.active.prop").has_value()) {
                const auto prop_map = build_prop_map(*target_active_type);
                auto inl = inline_active_properties(*pred_mod, *cand_schema, prop_map);
                if (!inl.ok()) {
                    checks.push_back(ProofCheckResult{
                        "predicate_inline",
                        ProofCheckStatus::Unknown,
                        0,
                        "Failed to inline ActiveType properties: " +
                            format_diagnostics(inl.diagnostics()),
                        "",
                    });
                    return;
                }
                pred_inlined_storage.emplace(std::move(inl.value()));
                pred_mod = &(*pred_inlined_storage);
            }

            std::vector<AstModule> target_invs;
            if (target_active_type != nullptr) {
                if (auto err = inline_target_active_invariants(*target_active_type, target_invs)) {
                    checks.push_back(ProofCheckResult{
                        "predicate_target_invariants",
                        ProofCheckStatus::Unknown,
                        0,
                        *err,
                        "",
                    });
                    return;
                }
            }

            auto setup_pred_model =
                [&](SymbolicLensPredModel& model,
                    const std::vector<AstTypePrescanner::PrescanItem>& extra_items,
                    z3::expr_vector& assumptions) -> std::optional<z3::expr> {
                std::vector<AstTypePrescanner::PrescanItem> items;
                items.reserve(target_invs.size() + 1 + extra_items.size());
                for (const AstModule& ti : target_invs) {
                    items.push_back({&ti, &model.inv_ops, BufView::In});
                }
                items.push_back({pred_mod, &model.cand_ops, BufView::In});
                for (const auto& ex : extra_items) {
                    items.push_back(ex);
                }
                model.prescan_batch(items);

                if (target_active_type != nullptr) {
                    model.collect_target_shape_axioms(*target_active_type, assumptions);
                    for (const AstModule& ti : target_invs) {
                        auto r = model.lower_expr_checked(
                            ti, ti.roots[0], model.inv_ops, model.lctx_inv, BufView::In);
                        if (!r.ok()) {
                            return std::nullopt;
                        }
                        assumptions.push_back(smt::coerce_to_bool(model.zctx, *r.expr));
                    }
                }

                auto pr = model.lower_expr_checked(
                    *pred_mod, pred_mod->roots[0], model.cand_ops, model.lctx_cand, BufView::In);
                if (!pr.ok()) {
                    return std::nullopt;
                }
                return smt::coerce_to_bool(model.zctx, *pr.expr);
            };

            // 1. Satisfiability check (detect dead filters)
            if (check_satisfiable) {
                const auto t0 = std::chrono::steady_clock::now();
                z3::context zctx;
                SymbolicLensPredModel model(zctx, *cand_schema, *inv_schema, target_active_type);
                z3::expr_vector assumptions(zctx);
                auto pred_expr = setup_pred_model(model, {}, assumptions);

                if (!pred_expr.has_value() || !model.exact) {
                    checks.push_back(ProofCheckResult{
                        "predicate_satisfiable",
                        ProofCheckStatus::Unknown,
                        elapsed_ms_since(t0),
                        model.inexact_reason.empty()
                            ? "Inexact symbolic model prevented satisfiability check"
                            : model.inexact_reason,
                        "",
                    });
                } else {
                    z3::solver solver(zctx);
                    configure_solver(zctx, solver, timeout_ms);
                    for (unsigned i = 0; i < assumptions.size(); ++i) {
                        solver.add(assumptions[i]);
                    }
                    solver.add(*pred_expr);

                    const z3::check_result cr = solver.check();
                    if (cr == z3::sat) {
                        checks.push_back(ProofCheckResult{
                            "predicate_satisfiable",
                            ProofCheckStatus::Proven,
                            elapsed_ms_since(t0),
                            "Predicate is satisfiable",
                            "",
                        });
                    } else if (cr == z3::unsat) {
                        const std::string detail = "Predicate is unsatisfiable (dead filter)";
                        checks.push_back(ProofCheckResult{
                            "predicate_satisfiable",
                            ProofCheckStatus::Counterexample,
                            elapsed_ms_since(t0),
                            detail,
                            make_reason_witness_json("unsatisfiable", detail),
                        });
                    } else {
                        checks.push_back(ProofCheckResult{
                            "predicate_satisfiable",
                            ProofCheckStatus::Unknown,
                            elapsed_ms_since(t0),
                            solver.reason_unknown(),
                            "",
                        });
                    }
                }
            }

            // 2. Caller-supplied SafetyInvariantSpec checks
            for (size_t i = 0; i < safety_invariants.size(); ++i) {
                const auto t0 = std::chrono::steady_clock::now();
                std::optional<DecodedInvariant> decoded;
                if (auto err_res = decode_and_inline_invariant(
                        safety_invariants[i], i, *inv_schema, inv_ops, target_active_type, t0, decoded)) {
                    checks.push_back(std::move(*err_res));
                    continue;
                }

                z3::context zctx;
                SymbolicLensPredModel model(zctx, *cand_schema, *inv_schema, target_active_type);
                std::vector<AstTypePrescanner::PrescanItem> extra_items;
                if (decoded->pre_mod.has_value()) {
                    extra_items.push_back({&(*decoded->pre_mod), &model.inv_ops, BufView::In});
                }
                extra_items.push_back({&decoded->prop_mod, &model.inv_ops, BufView::In});

                z3::expr_vector assumptions(zctx);
                auto pred_expr = setup_pred_model(model, extra_items, assumptions);
                if (!pred_expr.has_value()) {
                    checks.push_back(ProofCheckResult{
                        decoded->check_name,
                        ProofCheckStatus::Unknown,
                        elapsed_ms_since(t0),
                        model.inexact_reason.empty()
                            ? "Failed to lower predicate AST"
                            : model.inexact_reason,
                        "",
                    });
                    continue;
                }

                const bool uses_result_var =
                    ast_contains_var(decoded->prop_mod,
                                     decoded->prop_mod.roots[0],
                                     model.inv_ops.ctrl_var,
                                     "$result") ||
                    (decoded->pre_mod.has_value() &&
                     ast_contains_var(*decoded->pre_mod,
                                      decoded->pre_mod->roots[0],
                                      model.inv_ops.ctrl_var,
                                      "$result"));

                if (uses_result_var) {
                    model.lctx_inv.bind_local("$result", *pred_expr);
                }

                std::optional<z3::expr> pre_expr;
                if (decoded->pre_mod.has_value()) {
                    auto pr = model.lower_expr_checked(*decoded->pre_mod,
                                                       decoded->pre_mod->roots[0],
                                                       model.inv_ops,
                                                       model.lctx_inv,
                                                       BufView::In);
                    if (pr.ok()) {
                        pre_expr.emplace(smt::coerce_to_bool(zctx, *pr.expr));
                    }
                }

                auto prop_r = model.lower_expr_checked(decoded->prop_mod,
                                                       decoded->prop_mod.roots[0],
                                                       model.inv_ops,
                                                       model.lctx_inv,
                                                       BufView::In);

                if (!model.exact || !prop_r.ok() ||
                    (decoded->pre_mod.has_value() && !pre_expr.has_value())) {
                    checks.push_back(ProofCheckResult{
                        decoded->check_name,
                        ProofCheckStatus::Unknown,
                        elapsed_ms_since(t0),
                        model.inexact_reason.empty()
                            ? "Inexact symbolic model prevented a sound proof"
                            : model.inexact_reason,
                        "",
                    });
                    continue;
                }

                z3::solver solver(zctx);
                configure_solver(zctx, solver, timeout_ms);
                for (unsigned k = 0; k < assumptions.size(); ++k) {
                    solver.add(assumptions[k]);
                }
                if (!uses_result_var) {
                    solver.add(*pred_expr);
                }
                if (pre_expr.has_value()) {
                    solver.add(*pre_expr);
                }
                solver.add(!smt::coerce_to_bool(zctx, *prop_r.expr));

                const z3::check_result cr = solver.check();
                if (cr == z3::unsat) {
                    checks.push_back(ProofCheckResult{
                        decoded->check_name,
                        ProofCheckStatus::Proven,
                        elapsed_ms_since(t0),
                        "Predicate satisfies safety invariant '" + decoded->check_name + "'",
                        "",
                    });
                } else if (cr == z3::sat) {
                    checks.push_back(ProofCheckResult{
                        decoded->check_name,
                        ProofCheckStatus::Counterexample,
                        elapsed_ms_since(t0),
                        "Counterexample found violating predicate safety invariant '" +
                            decoded->check_name + "'",
                        model.extract_witness_json(solver.get_model(), /*include_out=*/false),
                    });
                } else {
                    checks.push_back(ProofCheckResult{
                        decoded->check_name,
                        ProofCheckStatus::Unknown,
                        elapsed_ms_since(t0),
                        solver.reason_unknown(),
                        "",
                    });
                }
            }

            // 3. When neither satisfiability nor invariants requested, still verify exactness
            if (!check_satisfiable && safety_invariants.empty()) {
                const auto t0 = std::chrono::steady_clock::now();
                z3::context zctx;
                SymbolicLensPredModel model(zctx, *cand_schema, *inv_schema, target_active_type);
                z3::expr_vector assumptions(zctx);
                auto pred_expr = setup_pred_model(model, {}, assumptions);
                if (!pred_expr.has_value() || !model.exact) {
                    checks.push_back(ProofCheckResult{
                        "predicate_symbolic_model",
                        ProofCheckStatus::Unknown,
                        elapsed_ms_since(t0),
                        model.inexact_reason.empty()
                            ? "Predicate AST contains unmodeled operations"
                            : model.inexact_reason,
                        "",
                    });
                } else {
                    checks.push_back(ProofCheckResult{
                        "predicate_symbolic_model",
                        ProofCheckStatus::Proven,
                        elapsed_ms_since(t0),
                        "Predicate AST symbolically modeled cleanly",
                        "",
                    });
                }
            }
        });
    };
}

// ============================================================================
// 3. make_lens_z3_hook
// ============================================================================

FormalVerifierHook make_lens_z3_hook() {
    return [](const SynthesisProfile& profile,
              const CompiledArtifact& compiled,
              const std::vector<SafetyInvariantSpec>& safety_invariants,
              uint32_t timeout_ms,
              const ActiveTypeRegistry*,
              const ActiveType* target_active_type) -> std::vector<ProofCheckResult> {
        return run_z3_hook_boundary("lens_z3", [&](std::vector<ProofCheckResult>& checks) {
            if (!compiled.ast || compiled.ast->roots.empty()) {
                checks.push_back(ProofCheckResult{
                    "lens",
                    ProofCheckStatus::Unknown,
                    0,
                    "Compiled lens AST is missing",
                    "",
                });
                return;
            }

            const std::shared_ptr<const Schema> cand_schema =
                profile.schema ? profile.schema : default_lens_schema();
            const std::shared_ptr<const Schema> inv_schema =
                (target_active_type != nullptr && target_active_type->schema())
                    ? target_active_type->schema()
                    : default_active_schema();
            const CachedOps inv_ops(*inv_schema);

            std::optional<AstModule> lens_inlined_storage;
            const AstModule* lens_mod = compiled.ast.get();
            if (target_active_type != nullptr &&
                cand_schema->find_op("lite3.active.prop").has_value()) {
                const auto prop_map = build_prop_map(*target_active_type);
                auto inl = inline_active_properties(*lens_mod, *cand_schema, prop_map);
                if (!inl.ok()) {
                    checks.push_back(ProofCheckResult{
                        "lens_inline",
                        ProofCheckStatus::Unknown,
                        0,
                        "Failed to inline ActiveType properties: " +
                            format_diagnostics(inl.diagnostics()),
                        "",
                    });
                    return;
                }
                lens_inlined_storage.emplace(std::move(inl.value()));
                lens_mod = &(*lens_inlined_storage);
            }

            std::vector<AstModule> target_invs;
            if (target_active_type != nullptr) {
                if (auto err = inline_target_active_invariants(*target_active_type, target_invs)) {
                    checks.push_back(ProofCheckResult{
                        "lens_target_invariants",
                        ProofCheckStatus::Unknown,
                        0,
                        *err,
                        "",
                    });
                    return;
                }
            }

            // If no caller safety invariants were provided, symbolically execute the lens so any
            // unmodeled ops (e.g. core.control.for_each) still fail closed to Unknown.
            if (safety_invariants.empty()) {
                const auto t0 = std::chrono::steady_clock::now();
                z3::context zctx;
                SymbolicLensPredModel model(zctx, *cand_schema, *inv_schema, target_active_type);
                std::vector<AstTypePrescanner::PrescanItem> items;
                for (const AstModule& ti : target_invs) {
                    items.push_back({&ti, &model.inv_ops, BufView::In});
                }
                items.push_back({lens_mod, &model.cand_ops, BufView::In});
                model.prescan_batch(items);

                SymbolicStateMap out_state;
                model.exec_lens_stmt(*lens_mod, lens_mod->roots[0], out_state);

                if (!model.exact) {
                    checks.push_back(ProofCheckResult{
                        "lens_symbolic_model",
                        ProofCheckStatus::Unknown,
                        elapsed_ms_since(t0),
                        model.inexact_reason.empty()
                            ? "Lens AST contains unmodeled operations"
                            : model.inexact_reason,
                        "",
                    });
                } else {
                    checks.push_back(ProofCheckResult{
                        "lens_symbolic_model",
                        ProofCheckStatus::Proven,
                        elapsed_ms_since(t0),
                        "Lens AST symbolically modeled cleanly",
                        "",
                    });
                }
                return;
            }

            for (size_t i = 0; i < safety_invariants.size(); ++i) {
                const auto t0 = std::chrono::steady_clock::now();
                std::optional<DecodedInvariant> decoded;
                if (auto err_res = decode_and_inline_invariant(
                        safety_invariants[i], i, *inv_schema, inv_ops, target_active_type, t0, decoded)) {
                    checks.push_back(std::move(*err_res));
                    continue;
                }

                z3::context zctx;
                SymbolicLensPredModel model(zctx, *cand_schema, *inv_schema, target_active_type);

                std::vector<AstTypePrescanner::PrescanItem> items;
                for (const AstModule& ti : target_invs) {
                    items.push_back({&ti, &model.inv_ops, BufView::In});
                }
                items.push_back({lens_mod, &model.cand_ops, BufView::In});
                if (decoded->pre_mod.has_value()) {
                    items.push_back({&(*decoded->pre_mod), &model.inv_ops, BufView::In});
                }
                items.push_back({&decoded->prop_mod, &model.inv_ops, BufView::Out});
                model.prescan_batch(items);

                z3::expr_vector assumptions(zctx);
                if (target_active_type != nullptr) {
                    model.collect_target_shape_axioms(*target_active_type, assumptions);
                    for (const AstModule& ti : target_invs) {
                        auto r = model.lower_expr_checked(
                            ti, ti.roots[0], model.inv_ops, model.lctx_inv, BufView::In);
                        if (r.ok()) {
                            assumptions.push_back(smt::coerce_to_bool(zctx, *r.expr));
                        }
                    }
                }

                // Symbolically execute lens statement: in + ctx -> out_state
                SymbolicStateMap out_state;
                model.lctx_cand.set_locals({});
                model.local_non_null.clear();
                model.exec_lens_stmt(*lens_mod, lens_mod->roots[0], out_state);
                model.lctx_cand.set_locals({});
                model.local_non_null.clear();

                z3::solver solver(zctx);
                configure_solver(zctx, solver, timeout_ms);
                for (unsigned k = 0; k < assumptions.size(); ++k) {
                    solver.add(assumptions[k]);
                }

                // Bind out_state to canonical out.* / out.has.* vars
                model.bind_out_state(out_state, solver);

                // Lower precondition on `in.*` + `ctx.*`
                std::optional<z3::expr> pre_expr;
                if (decoded->pre_mod.has_value()) {
                    auto pr = model.lower_expr_checked(*decoded->pre_mod,
                                                       decoded->pre_mod->roots[0],
                                                       model.inv_ops,
                                                       model.lctx_inv,
                                                       BufView::In);
                    if (pr.ok()) {
                        pre_expr.emplace(smt::coerce_to_bool(zctx, *pr.expr));
                    }
                }

                // Lower property on `out.*` + `ctx.*` (with old_get/old_has reading `in.*`)
                auto prop_r = model.lower_expr_checked(decoded->prop_mod,
                                                       decoded->prop_mod.roots[0],
                                                       model.inv_ops,
                                                       model.lctx_inv,
                                                       BufView::Out);

                if (!model.exact || !prop_r.ok() ||
                    (decoded->pre_mod.has_value() && !pre_expr.has_value())) {
                    checks.push_back(ProofCheckResult{
                        decoded->check_name,
                        ProofCheckStatus::Unknown,
                        elapsed_ms_since(t0),
                        model.inexact_reason.empty()
                            ? "Inexact symbolic lens model prevented a sound proof"
                            : model.inexact_reason,
                        "",
                    });
                    continue;
                }

                if (pre_expr.has_value()) {
                    solver.add(*pre_expr);
                }
                solver.add(!smt::coerce_to_bool(zctx, *prop_r.expr));

                const z3::check_result cr = solver.check();
                if (cr == z3::unsat) {
                    checks.push_back(ProofCheckResult{
                        decoded->check_name,
                        ProofCheckStatus::Proven,
                        elapsed_ms_since(t0),
                        "Lens satisfies safety invariant '" + decoded->check_name + "'",
                        "",
                    });
                } else if (cr == z3::sat) {
                    checks.push_back(ProofCheckResult{
                        decoded->check_name,
                        ProofCheckStatus::Counterexample,
                        elapsed_ms_since(t0),
                        "Counterexample found violating lens safety invariant '" +
                            decoded->check_name + "'",
                        model.extract_witness_json(solver.get_model(), /*include_out=*/true),
                    });
                } else {
                    checks.push_back(ProofCheckResult{
                        decoded->check_name,
                        ProofCheckStatus::Unknown,
                        elapsed_ms_since(t0),
                        solver.reason_unknown(),
                        "",
                    });
                }
            }
        });
    };
}

// ============================================================================
// 4. attach_builtin_z3_verifiers
// ============================================================================

void attach_builtin_z3_verifiers(SynthesisRegistry& reg) {
    if (reg.find("dendron.predicate.v1")) {
        (void)reg.set_formal_verifier("dendron.predicate.v1", make_predicate_z3_hook(true));
    }
    if (reg.find("dendron.lens.v1")) {
        (void)reg.set_formal_verifier("dendron.lens.v1", make_lens_z3_hook());
    }
    if (reg.find("dendron.active_type.v1")) {
        (void)reg.set_formal_verifier("dendron.active_type.v1", make_active_type_z3_hook());
    }
}

}  // namespace dendron::synth
