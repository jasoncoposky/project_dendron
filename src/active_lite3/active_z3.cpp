#include "dendron/active_z3.hpp"

#include <cmath>
#include <cstdio>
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

namespace dendron {

namespace {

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

enum class StateView : uint8_t {
    Self = 0,
    Old = 1,
    New = 2,
};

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

[[nodiscard]] OpId find_op_or_invalid(const Schema& schema, std::string_view name) noexcept {
    if (auto id = schema.find_op(name)) {
        return *id;
    }
    return kInvalidOp;
}

[[nodiscard]] std::string format_diagnostics(const std::vector<Diagnostic>& diags) {
    if (diags.empty()) {
        return "unknown error";
    }
    return diags.front().message;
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

    OpId active_old_get = kInvalidOp;
    OpId active_old_has = kInvalidOp;
    OpId active_new_get = kInvalidOp;
    OpId active_new_has = kInvalidOp;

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
          active_old_get(find_op_or_invalid(s, "lite3.active.old_get")),
          active_old_has(find_op_or_invalid(s, "lite3.active.old_has")),
          active_new_get(find_op_or_invalid(s, "lite3.active.new_get")),
          active_new_has(find_op_or_invalid(s, "lite3.active.new_has")) {}
};

struct SymbolicField {
    z3::expr has;
    z3::expr val;
};

using SymbolicStateMap = std::map<std::string, SymbolicField, std::less<>>;

struct NamedAst {
    std::string name;
    AstModule mod;
};

[[nodiscard]] std::optional<std::pair<z3::expr, z3::expr>> align_ite_branches(
    z3::context& ctx,
    const z3::expr& a,
    const z3::expr& b) {
    if (Z3_is_eq_sort(ctx, a.get_sort(), b.get_sort())) {
        return std::make_pair(a, b);
    }
    if ((a.is_int() || a.is_real()) && (b.is_int() || b.is_real())) {
        return std::make_pair(smt::coerce_to_real(ctx, a), smt::coerce_to_real(ctx, b));
    }
    return std::nullopt;
}

/// Top-level exclusion matching `lens_lite3.cpp`'s `handle_lens_copy_all_except`:
/// only top-level keys (entries without `.`) can match; excluding top-level `meta`
/// also excludes nested `meta.*` paths.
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

void configure_solver(z3::context& ctx, z3::solver& solver, uint32_t timeout_ms) {
    z3::params p(ctx);
    p.set("timeout", timeout_ms);
    solver.set(p);
}

[[nodiscard]] ActiveProofResult make_error_result(std::string msg, bool exact = true) {
    return ActiveProofResult{ActiveProofStatus::Error, std::nullopt, std::move(msg), exact};
}

[[nodiscard]] z3::expr conjoin_or_true(z3::context& ctx, const z3::expr_vector& vec) {
    if (vec.empty()) {
        return ctx.bool_val(true);
    }
    return z3::mk_and(vec);
}

}  // namespace

struct SymbolicActiveEnv::Impl {
    z3::context& zctx;
    const ActiveType& old_type;
    const ActiveType& new_type;
    bool single_state_mode = true;
    StateView active_view = StateView::Self;

    z3::sort bytes_sort;
    z3::sort map_sort;
    z3::sort list_sort;

    CachedOps old_ops;
    CachedOps new_ops;
    smt::Z3LoweringContext lctx_old;
    smt::Z3LoweringContext lctx_new;

    std::unordered_map<std::string, std::shared_ptr<const AstModule>> old_prop_map;
    std::unordered_map<std::string, std::shared_ptr<const AstModule>> new_prop_map;

    std::map<std::string, TypeId, std::less<>> old_field_types;
    std::map<std::string, TypeId, std::less<>> new_field_types;
    std::map<std::string, TypeId, std::less<>> ctx_types;
    std::map<std::string, const FieldSpec*, std::less<>> old_field_specs;
    std::map<std::string, const FieldSpec*, std::less<>> new_field_specs;
    std::set<std::string, std::less<>> field_universe;

    std::map<std::string, z3::expr, std::less<>> all_vars;
    std::map<std::string, z3::expr, std::less<>> local_has;
    bool exact = true;
    std::string inexact_reason;

    Impl(z3::context& ctx,
         const ActiveType& old_t,
         const ActiveType& new_t,
         bool single_mode)
        : zctx(ctx),
          old_type(old_t),
          new_type(new_t),
          single_state_mode(single_mode),
          active_view(single_mode ? StateView::Self : StateView::Old),
          bytes_sort(ctx.uninterpreted_sort("DendronBytes")),
          map_sort(ctx.uninterpreted_sort("DendronMap")),
          list_sort(ctx.uninterpreted_sort("DendronList")),
          old_ops(*old_t.schema()),
          new_ops(*new_t.schema()),
          lctx_old(ctx, *old_t.schema()),
          lctx_new(ctx, *new_t.schema()),
          old_prop_map(build_prop_map(old_t)),
          new_prop_map(build_prop_map(new_t)) {
        for (const FieldSpec& fs : old_type.flattened_def().fields) {
            old_field_specs.insert_or_assign(fs.name, &fs);
            old_field_types.insert_or_assign(fs.name, effective_field_type(fs));
            field_universe.insert(fs.name);
        }
        for (const FieldSpec& fs : new_type.flattened_def().fields) {
            new_field_specs.insert_or_assign(fs.name, &fs);
            new_field_types.insert_or_assign(fs.name, effective_field_type(fs));
            field_universe.insert(fs.name);
        }

        install_dialect_lowerer(lctx_old, old_ops);
        install_dialect_lowerer(lctx_new, new_ops);
    }

    void mark_inexact(std::string reason) {
        exact = false;
        if (inexact_reason.empty()) {
            inexact_reason = std::move(reason);
        }
    }

    [[nodiscard]] bool has_child_keys_in_universe(std::string_view key) const {
        std::string prefix(key);
        prefix.push_back('.');
        auto it = field_universe.lower_bound(prefix);
        return it != field_universe.end() && it->starts_with(prefix);
    }

    [[nodiscard]] bool expr_matches_type(const z3::expr& e, TypeId t) const {
        switch (t) {
            case kTypeBool:
                return e.is_bool();
            case kTypeInt64:
                return e.is_int();
            case kTypeFloat64:
                return e.is_real();
            case kTypeString:
                return is_string_expr(e);
            case kTypeBytes:
                return Z3_is_eq_sort(zctx, e.get_sort(), bytes_sort);
            case kTypeMap:
                return Z3_is_eq_sort(zctx, e.get_sort(), map_sort);
            case kTypeList:
                return Z3_is_eq_sort(zctx, e.get_sort(), list_sort);
            default:
                return e.is_int();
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
                    return smt::LowerResult::failure(node.id(), "active/lens op missing string 'path'");
                }
                const std::string_view path = path_attr->value.as_string_view();

                if (op == ops.lens_ctx_get) {
                    return smt::LowerResult::success(get_ctx_var(path, lookup_ctx_type(path)));
                }
                if (op == ops.active_old_get) {
                    return smt::LowerResult::success(get_state_field_var(StateView::Old, path));
                }
                if (op == ops.active_old_has) {
                    return smt::LowerResult::success(get_state_has_var(StateView::Old, path));
                }
                if (op == ops.active_new_get) {
                    return smt::LowerResult::success(get_state_field_var(StateView::New, path));
                }
                if (op == ops.active_new_has) {
                    return smt::LowerResult::success(get_state_has_var(StateView::New, path));
                }
                if (op == ops.lens_get) {
                    return smt::LowerResult::success(get_state_field_var(active_view, path));
                }
                // ops.lens_has
                return smt::LowerResult::success(get_state_has_var(active_view, path));
            });
    }

    [[nodiscard]] std::string_view prefix_for(StateView view) const noexcept {
        switch (view) {
            case StateView::Self:
                return "self";
            case StateView::Old:
                return "old";
            case StateView::New:
                return "new";
        }
        return "self";
    }

    [[nodiscard]] TypeId lookup_field_type(StateView view, std::string_view name) const {
        const auto& primary = (view == StateView::New) ? new_field_types : old_field_types;
        if (auto it = primary.find(name); it != primary.end() && is_known_field_type(it->second)) {
            return it->second;
        }
        const auto& secondary = (view == StateView::New) ? old_field_types : new_field_types;
        if (auto it = secondary.find(name); it != secondary.end() && is_known_field_type(it->second)) {
            return it->second;
        }
        return kTypeInt64;
    }

    [[nodiscard]] TypeId lookup_ctx_type(std::string_view name) const {
        if (auto it = ctx_types.find(name); it != ctx_types.end() && is_known_field_type(it->second)) {
            return it->second;
        }
        return kTypeInt64;
    }

    [[nodiscard]] z3::expr get_or_create_var(std::string_view full_name, TypeId type) {
        auto it = all_vars.find(full_name);
        if (it != all_vars.end() && expr_matches_type(it->second, type)) {
            return it->second;
        }
        std::string key(full_name);
        z3::expr v = [&]() -> z3::expr {
            switch (type) {
                case kTypeBool:
                    return zctx.bool_const(key.c_str());
                case kTypeInt64:
                    return zctx.int_const(key.c_str());
                case kTypeFloat64:
                    return zctx.real_const(key.c_str());
                case kTypeString:
                    return zctx.string_const(key.c_str());
                case kTypeBytes:
                    return zctx.constant(key.c_str(), bytes_sort);
                case kTypeMap:
                    return zctx.constant(key.c_str(), map_sort);
                case kTypeList:
                    return zctx.constant(key.c_str(), list_sort);
                default:
                    return zctx.int_const(key.c_str());
            }
        }();
        all_vars.insert_or_assign(std::move(key), v);
        return v;
    }

    [[nodiscard]] z3::expr get_state_field_var(StateView view,
                                               std::string_view name,
                                               std::optional<TypeId> explicit_type = std::nullopt) {
        field_universe.emplace(name);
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

    [[nodiscard]] z3::expr get_state_has_var(StateView view, std::string_view name) {
        field_universe.emplace(name);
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
        if (auto it = all_vars.find(full); it != all_vars.end() && expr_matches_type(it->second, type)) {
            return it->second;
        }
        if (is_known_field_type(type)) {
            ctx_types.insert_or_assign(std::string(name), type);
        }
        return get_or_create_var(full, type);
    }

    // ------------------------------------------------------------------------
    // Sort Inference Pre-Scan (handles ctx_get, untyped fields, scoped lets)
    // ------------------------------------------------------------------------

    struct InferenceState {
        std::map<std::string, TypeId, std::less<>> local_types;
        bool changed = false;
    };

    void record_field_type(StateView view, std::string_view path, TypeId t, InferenceState& st) {
        field_universe.emplace(path);
        if (!is_known_field_type(t)) return;
        auto& target = (view == StateView::New) ? new_field_types : old_field_types;
        auto it = target.find(path);
        if (it == target.end() || !is_known_field_type(it->second)) {
            target.insert_or_assign(std::string(path), t);
            st.changed = true;
        }
        if (&old_type == &new_type) {
            auto& other = (view == StateView::New) ? old_field_types : new_field_types;
            auto it2 = other.find(path);
            if (it2 == other.end() || !is_known_field_type(it2->second)) {
                other.insert_or_assign(std::string(path), t);
                st.changed = true;
            }
        }
    }

    void record_ctx_type(std::string_view path, TypeId t, InferenceState& st) {
        if (!is_known_field_type(t)) return;
        auto it = ctx_types.find(path);
        if (it == ctx_types.end() || !is_known_field_type(it->second)) {
            ctx_types.insert_or_assign(std::string(path), t);
            st.changed = true;
        }
    }

    [[nodiscard]] TypeId infer_expr_type(const AstModule& mod,
                                         NodeId id,
                                         const CachedOps& ops,
                                         StateView default_view,
                                         const InferenceState& st) const {
        if (id >= mod.nodes.size()) return kTypeAny;
        NodeView nv(&mod, id);
        const OpId op = nv.op();

        if (op == ops.lit_bool) return kTypeBool;
        if (op == ops.lit_i64) return kTypeInt64;
        if (op == ops.lit_f64) return kTypeFloat64;
        if (op == ops.lit_str) return kTypeString;

        if (op == ops.all_of || op == ops.any_of || op == ops.logic_not ||
            op == ops.eq || op == ops.neq || op == ops.lt || op == ops.lte ||
            op == ops.gt || op == ops.gte || op == ops.cmp_in || op == ops.prefix ||
            op == ops.between || op == ops.lens_has || op == ops.active_old_has ||
            op == ops.active_new_has) {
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
                TypeId tt = infer_expr_type(mod, ch[1], ops, default_view, st);
                if (is_known_field_type(tt)) return tt;
                return infer_expr_type(mod, ch[2], ops, default_view, st);
            }
            return kTypeAny;
        }

        if (op == ops.ctrl_var) {
            if (const AttrEntry* na = nv.find_attr_hashed(kHashName, "name");
                na && na->value.type_id() == kTypeString) {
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
                const StateView v = (op == ops.active_old_get)
                                        ? StateView::Old
                                        : ((op == ops.active_new_get) ? StateView::New : default_view);
                const auto& m = (v == StateView::New) ? new_field_types : old_field_types;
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
                                 StateView default_view,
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
                const StateView v = (op == ops.active_old_get)
                                        ? StateView::Old
                                        : ((op == ops.active_new_get) ? StateView::New : default_view);
                record_field_type(v, pa->value.as_string_view(), expected, st);
            }
            return;
        }
        if (op == ops.ctrl_var) {
            if (const AttrEntry* na = nv.find_attr_hashed(kHashName, "name");
                na && na->value.type_id() == kTypeString) {
                auto it = st.local_types.find(na->value.as_string_view());
                if (it == st.local_types.end() || !is_known_field_type(it->second)) {
                    st.local_types.insert_or_assign(std::string(na->value.as_string_view()), expected);
                    st.changed = true;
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
        }
    }

    void scan_node_for_types(const AstModule& mod,
                             NodeId id,
                             const CachedOps& ops,
                             StateView default_view,
                             InferenceState& st) {
        if (id >= mod.nodes.size()) return;
        NodeView nv(&mod, id);
        const OpId op = nv.op();
        const auto ch = nv.children();

        // Scoped statement blocks: mirror lexical scoping of core.control.let
        if (op == ops.ctrl_seq) {
            auto saved_locals = st.local_types;
            for (NodeId cid : ch) {
                scan_node_for_types(mod, cid, ops, default_view, st);
            }
            // Propagate newly discovered types for pre-existing outer vars (not shadowed ones)
            st.local_types = std::move(saved_locals);
            return;
        }

        if (op == ops.ctrl_if) {
            if (!ch.empty()) {
                scan_node_for_types(mod, ch[0], ops, default_view, st);
                if (!is_known_field_type(infer_expr_type(mod, ch[0], ops, default_view, st))) {
                    propagate_expected_type(mod, ch[0], kTypeBool, ops, default_view, st);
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

        // Record all touched field paths in the universe
        if (op == ops.lens_get || op == ops.lens_has || op == ops.active_old_get ||
            op == ops.active_old_has || op == ops.active_new_get || op == ops.active_new_has) {
            if (const AttrEntry* pa = nv.find_attr_hashed(kHashPath, "path");
                pa && pa->value.type_id() == kTypeString) {
                field_universe.emplace(pa->value.as_string_view());
            }
        }

        if (op == ops.lens_set || op == ops.lens_set_if_missing || op == ops.lens_mask) {
            if (const AttrEntry* ka = nv.find_attr_hashed(kHashKey, "key");
                ka && ka->value.type_id() == kTypeString) {
                const std::string_view key = ka->value.as_string_view();
                field_universe.emplace(key);
                if (!ch.empty()) {
                    scan_node_for_types(mod, ch[0], ops, default_view, st);
                    TypeId val_t = infer_expr_type(mod, ch[0], ops, default_view, st);
                    auto it = new_field_types.find(key);
                    TypeId key_t = (it != new_field_types.end()) ? it->second : kTypeAny;
                    if (is_known_field_type(key_t)) {
                        propagate_expected_type(mod, ch[0], key_t, ops, default_view, st);
                    } else if (is_known_field_type(val_t)) {
                        record_field_type(StateView::New, key, val_t, st);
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
            const AttrEntry* sa = nv.find_attr_hashed(kHashSrc, "src");
            if (sa && sa->value.type_id() == kTypeString) {
                const std::string_view src = sa->value.as_string_view();
                const AttrEntry* da = nv.find_attr_hashed(kHashDst, "dst");
                const std::string_view dst =
                    (da && da->value.type_id() == kTypeString && !da->value.as_string_view().empty())
                        ? da->value.as_string_view()
                        : path_leaf_segment(src);
                field_universe.emplace(src);
                field_universe.emplace(dst);
                TypeId st_t = kTypeAny;
                if (auto it = old_field_types.find(src); it != old_field_types.end()) st_t = it->second;
                TypeId dt_t = kTypeAny;
                if (auto it = new_field_types.find(dst); it != new_field_types.end()) dt_t = it->second;
                if (is_known_field_type(st_t) && !is_known_field_type(dt_t)) {
                    record_field_type(StateView::New, dst, st_t, st);
                } else if (is_known_field_type(dt_t) && !is_known_field_type(st_t)) {
                    record_field_type(StateView::Old, src, dt_t, st);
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
                if (auto it = new_field_types.find(from); it != new_field_types.end()) ft = it->second;
                TypeId tt = kTypeAny;
                if (auto it = new_field_types.find(to); it != new_field_types.end()) tt = it->second;
                if (is_known_field_type(ft) && !is_known_field_type(tt)) {
                    record_field_type(StateView::New, to, ft, st);
                } else if (is_known_field_type(tt) && !is_known_field_type(ft)) {
                    record_field_type(StateView::New, from, tt, st);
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
                    TypeId init_t = infer_expr_type(mod, ch[0], ops, default_view, st);
                    auto it = st.local_types.find(vname);
                    if (is_known_field_type(init_t)) {
                        if (it == st.local_types.end() || it->second != init_t) {
                            st.local_types.insert_or_assign(std::string(vname), init_t);
                            st.changed = true;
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
                TypeId t0 = infer_expr_type(mod, ch[0], ops, default_view, st);
                TypeId t1 = infer_expr_type(mod, ch[1], ops, default_view, st);
                if (is_known_field_type(t0) && !is_known_field_type(t1)) {
                    propagate_expected_type(mod, ch[1], t0, ops, default_view, st);
                } else if (is_known_field_type(t1) && !is_known_field_type(t0)) {
                    propagate_expected_type(mod, ch[0], t1, ops, default_view, st);
                }
            }
            return;
        }

        if (op == ops.between && ch.size() >= 3) {
            TypeId found = kTypeAny;
            for (size_t i = 0; i < 3; ++i) {
                TypeId t = infer_expr_type(mod, ch[i], ops, default_view, st);
                if (is_known_field_type(t)) {
                    found = t;
                    break;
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
                TypeId elem_t = list_val->as_list()->front().type_id();
                if (is_concrete_scalar_type(elem_t)) {
                    propagate_expected_type(mod, ch[0], elem_t, ops, default_view, st);
                }
            }
            return;
        }

        if (op == ops.add || op == ops.sub || op == ops.mul || op == ops.div || op == ops.neg) {
            TypeId num_t = kTypeInt64;
            for (NodeId cid : ch) {
                if (infer_expr_type(mod, cid, ops, default_view, st) == kTypeFloat64) {
                    num_t = kTypeFloat64;
                    break;
                }
            }
            for (NodeId cid : ch) {
                if (!is_concrete_scalar_type(infer_expr_type(mod, cid, ops, default_view, st))) {
                    propagate_expected_type(mod, cid, num_t, ops, default_view, st);
                }
            }
            return;
        }

        if (op == ops.all_of || op == ops.any_of || op == ops.logic_not) {
            for (NodeId cid : ch) {
                if (!is_concrete_scalar_type(infer_expr_type(mod, cid, ops, default_view, st))) {
                    propagate_expected_type(mod, cid, kTypeBool, ops, default_view, st);
                }
            }
            return;
        }

        if (op == ops.ite && !ch.empty()) {
            if (!is_concrete_scalar_type(infer_expr_type(mod, ch[0], ops, default_view, st))) {
                propagate_expected_type(mod, ch[0], kTypeBool, ops, default_view, st);
            }
            if (ch.size() >= 3) {
                TypeId t1 = infer_expr_type(mod, ch[1], ops, default_view, st);
                TypeId t2 = infer_expr_type(mod, ch[2], ops, default_view, st);
                if (is_known_field_type(t1) && !is_known_field_type(t2)) {
                    propagate_expected_type(mod, ch[2], t1, ops, default_view, st);
                } else if (is_known_field_type(t2) && !is_known_field_type(t1)) {
                    propagate_expected_type(mod, ch[1], t2, ops, default_view, st);
                }
            }
        }
    }

    void prescan_ast(const AstModule& mod, const CachedOps& ops, StateView default_view) {
        if (mod.roots.empty()) return;
        InferenceState st;
        for (int iter = 0; iter < 4; ++iter) {
            st.changed = false;
            scan_node_for_types(mod, mod.roots[0], ops, default_view, st);
            if (!st.changed) break;
        }
    }

    struct PrescanItem {
        const AstModule* mod = nullptr;
        const CachedOps* ops = nullptr;
        StateView view = StateView::Self;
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

    // ------------------------------------------------------------------------
    // Property Inlining & Expression Lowering
    // ------------------------------------------------------------------------

    [[nodiscard]] Result<AstModule> inline_for_type(const AstModule& raw, bool use_new_type) const {
        const ActiveType& t = use_new_type ? new_type : old_type;
        const auto& pmap = use_new_type ? new_prop_map : old_prop_map;
        return inline_active_properties(raw, *t.schema(), pmap);
    }

    [[nodiscard]] std::optional<std::string> inline_named_list(
        const std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>>& list,
        std::string_view kind,
        bool use_new_type,
        std::vector<NamedAst>& out) const {
        out.reserve(out.size() + list.size());
        for (const auto& [name, ast] : list) {
            if (!ast) {
                return std::string(kind) + " '" + name + "' has null AST";
            }
            auto inl = inline_for_type(*ast, use_new_type);
            if (!inl.ok()) {
                return "Failed to inline " + std::string(kind) + " '" + name + "': " +
                       format_diagnostics(inl.diagnostics());
            }
            out.push_back(NamedAst{name, std::move(inl.value())});
        }
        return std::nullopt;
    }

    [[nodiscard]] std::optional<std::string> inline_and_prescan_all_props(
        const ActiveType& type,
        StateView view,
        bool use_new) {
        const CachedOps& ops = use_new ? new_ops : old_ops;
        for (const auto& [pname, past] : type.flattened_def().properties) {
            if (!past) continue;
            auto inl = inline_for_type(*past, use_new);
            if (!inl.ok()) {
                return "Failed to inline property '" + pname + "': " +
                       format_diagnostics(inl.diagnostics());
            }
            prescan_ast(inl.value(), ops, view);
        }
        return std::nullopt;
    }

    [[nodiscard]] smt::LowerResult lower_expr_checked(const AstModule& mod,
                                                      NodeId id,
                                                      const CachedOps& ops,
                                                      smt::Z3LoweringContext& lctx) {
        if (ast_contains_op(mod, id, ops.lit_null)) {
            mark_inexact("core.literal.null inside compound expression is not modeled soundly");
        }
        smt::LowerResult r = lctx.lower_expr(mod, id);
        if (r.has_uninterpreted || lctx.has_uninterpreted()) {
            mark_inexact("uninterpreted operation prevented an exact proof");
        }
        return r;
    }

    [[nodiscard]] smt::LowerResult lower_inlined_expr(const AstModule& inlined,
                                                      StateView view,
                                                      bool use_new_schema = false) {
        if (inlined.roots.empty()) {
            return smt::LowerResult::failure(kInvalidNode, "AST module has no root node");
        }
        const StateView saved_view = active_view;
        active_view = view;
        struct Guard {
            StateView& slot;
            StateView prev;
            ~Guard() { slot = prev; }
        } guard{active_view, saved_view};

        const CachedOps& ops = use_new_schema ? new_ops : old_ops;
        smt::Z3LoweringContext& lctx = use_new_schema ? lctx_new : lctx_old;
        return lower_expr_checked(inlined, inlined.roots[0], ops, lctx);
    }

    [[nodiscard]] std::optional<std::string> lower_named_bool_list(
        const std::vector<NamedAst>& items,
        std::string_view kind,
        StateView view,
        bool use_new_schema,
        z3::expr_vector& out) {
        for (const NamedAst& item : items) {
            auto r = lower_inlined_expr(item.mod, view, use_new_schema);
            if (!r.ok()) {
                return "Failed to lower " + std::string(kind) + " '" + item.name + "': " + r.error;
            }
            out.push_back(smt::coerce_to_bool(zctx, *r.expr));
        }
        return std::nullopt;
    }

    [[nodiscard]] z3::expr lower_named_property(std::string_view prop_name, StateView view) {
        const bool use_new = (view == StateView::New && &old_type != &new_type);
        const auto& pmap = use_new ? new_prop_map : old_prop_map;
        auto it = pmap.find(std::string(prop_name));
        if (it == pmap.end() || !it->second) {
            throw std::runtime_error("Unknown ActiveType property: " + std::string(prop_name));
        }
        auto inlined = inline_for_type(*it->second, use_new);
        if (!inlined.ok()) {
            throw std::runtime_error("Failed to inline property '" + std::string(prop_name) +
                                     "': " + format_diagnostics(inlined.diagnostics()));
        }
        prescan_ast(inlined.value(), use_new ? new_ops : old_ops, view);
        auto res = lower_inlined_expr(inlined.value(), view, use_new);
        if (!res.ok()) {
            throw std::runtime_error("Failed to lower property '" + std::string(prop_name) +
                                     "': " + res.error);
        }
        return *res.expr;
    }

    // Computes whether an expression evaluates to a non-null (present) value in `old` + `ctx` state.
    [[nodiscard]] std::optional<z3::expr> compute_expr_has(
        const AstModule& mod,
        NodeId id,
        const CachedOps& ops,
        smt::Z3LoweringContext& lctx,
        std::string& err_out) {
        if (id >= mod.nodes.size()) {
            err_out = "Invalid NodeId computing expression presence";
            return std::nullopt;
        }
        NodeView nv(&mod, id);
        const OpId op = nv.op();

        if (op == ops.lit_null) {
            return zctx.bool_val(false);
        }
        if (op == ops.lens_get || op == ops.active_old_get) {
            const AttrEntry* pa = nv.find_attr_hashed(kHashPath, "path");
            if (!pa || pa->value.type_id() != kTypeString) {
                err_out = "get op missing string 'path'";
                return std::nullopt;
            }
            return get_state_has_var(StateView::Old, pa->value.as_string_view());
        }
        if (op == ops.ctrl_var) {
            const AttrEntry* na = nv.find_attr_hashed(kHashName, "name");
            if (na && na->value.type_id() == kTypeString) {
                if (auto it = local_has.find(na->value.as_string_view()); it != local_has.end()) {
                    return it->second;
                }
            }
            return zctx.bool_val(true);
        }
        if (op == ops.ite) {
            const auto ch = nv.children();
            if (ch.size() >= 3) {
                auto cr = lower_expr_checked(mod, ch[0], ops, lctx);
                if (!cr.ok()) {
                    err_out = cr.error;
                    return std::nullopt;
                }
                auto th = compute_expr_has(mod, ch[1], ops, lctx, err_out);
                if (!th) return std::nullopt;
                auto eh = compute_expr_has(mod, ch[2], ops, lctx, err_out);
                if (!eh) return std::nullopt;
                return z3::ite(smt::coerce_to_bool(zctx, *cr.expr), *th, *eh);
            }
        }
        if (op == ops.add || op == ops.sub || op == ops.mul || op == ops.div || op == ops.neg) {
            z3::expr_vector parts(zctx);
            for (NodeId cid : nv.children()) {
                auto ch_has = compute_expr_has(mod, cid, ops, lctx, err_out);
                if (!ch_has) return std::nullopt;
                parts.push_back(*ch_has);
            }
            return conjoin_or_true(zctx, parts);
        }
        return zctx.bool_val(true);
    }

    // ------------------------------------------------------------------------
    // Shape Axioms
    // ------------------------------------------------------------------------

    void collect_shape_axioms(const ActiveType& type,
                              StateView view,
                              z3::expr_vector& out) {
        for (const FieldSpec& fs : type.flattened_def().fields) {
            const TypeId eff_type = effective_field_type(fs);
            z3::expr has_e = get_state_has_var(view, fs.name);
            const std::optional<TypeId> explicit_type =
                is_known_field_type(eff_type) ? std::optional<TypeId>(eff_type) : std::nullopt;
            z3::expr val_e = get_state_field_var(view, fs.name, explicit_type);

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
    // Symbolic Lens Statement Executor (`lite3.lens@1` + `core.control.*`)
    // ------------------------------------------------------------------------

    [[nodiscard]] std::optional<std::string> merge_field_into_state(
        SymbolicStateMap& state,
        const std::string& dst,
        const z3::expr& src_has,
        const z3::expr& src_val,
        std::string_view op_name) {
        auto it = state.find(dst);
        if (it == state.end()) {
            state.emplace(dst, SymbolicField{src_has, src_val});
            return std::nullopt;
        }
        auto aligned = align_ite_branches(zctx, src_val, it->second.val);
        if (!aligned) {
            mark_inexact("Incompatible sorts in " + std::string(op_name) + " for field '" + dst + "'");
            return "Incompatible sorts in " + std::string(op_name) + " for field '" + dst + "'";
        }
        z3::expr nh = src_has || it->second.has;
        z3::expr nv_expr = z3::ite(src_has, aligned->first, aligned->second);
        it->second = SymbolicField{std::move(nh), std::move(nv_expr)};
        return std::nullopt;
    }

    [[nodiscard]] std::optional<std::string> exec_lens_stmt(
        const AstModule& mod,
        NodeId id,
        const CachedOps& ops,
        smt::Z3LoweringContext& lctx,
        SymbolicStateMap& state) {
        if (id >= mod.nodes.size()) {
            return "Invalid NodeId in lens statement";
        }
        NodeView nv(&mod, id);
        const OpId op = nv.op();
        const auto ch = nv.children();

        // Sequence (lexically scoped `let` bindings)
        if (op == ops.ctrl_seq) {
            auto saved_locals = lctx.locals();
            auto saved_local_has = local_has;
            struct SeqScopeGuard {
                smt::Z3LoweringContext& ctx;
                std::map<std::string, z3::expr, std::less<>>& has_map;
                std::map<std::string, z3::expr, std::less<>> prev_locals;
                std::map<std::string, z3::expr, std::less<>> prev_has;
                ~SeqScopeGuard() {
                    ctx.set_locals(std::move(prev_locals));
                    has_map = std::move(prev_has);
                }
            } scope{lctx, local_has, std::move(saved_locals), std::move(saved_local_has)};

            for (NodeId cid : ch) {
                if (auto err = exec_lens_stmt(mod, cid, ops, lctx, state)) {
                    return err;
                }
            }
            return std::nullopt;
        }

        // Let binding
        if (op == ops.ctrl_let) {
            const AttrEntry* na = nv.find_attr_hashed(kHashName, "name");
            if (!na || na->value.type_id() != kTypeString || ch.empty()) {
                return "core.control.let missing 'name' or init expression";
            }
            auto r = lower_expr_checked(mod, ch[0], ops, lctx);
            if (!r.ok()) return r.error;
            std::string has_err;
            auto h = compute_expr_has(mod, ch[0], ops, lctx, has_err);
            if (!h) return has_err;
            std::string vname(na->value.as_string_view());
            lctx.bind_local(vname, *r.expr);
            local_has.insert_or_assign(std::move(vname), std::move(*h));
            return std::nullopt;
        }

        // Conditional branch with ite state merge (inner branch `let` bindings stay scoped!)
        if (op == ops.ctrl_if) {
            if (ch.size() < 2) {
                return "core.control.if requires cond and then children";
            }
            auto cr = lower_expr_checked(mod, ch[0], ops, lctx);
            if (!cr.ok()) return cr.error;
            z3::expr cond = smt::coerce_to_bool(zctx, *cr.expr);

            auto locals_before = lctx.locals();
            auto local_has_before = local_has;
            SymbolicStateMap then_state = state;
            if (auto err = exec_lens_stmt(mod, ch[1], ops, lctx, then_state)) {
                lctx.set_locals(std::move(locals_before));
                local_has = std::move(local_has_before);
                return err;
            }

            lctx.set_locals(locals_before);
            local_has = local_has_before;
            SymbolicStateMap else_state = state;
            if (ch.size() >= 3) {
                if (auto err = exec_lens_stmt(mod, ch[2], ops, lctx, else_state)) {
                    lctx.set_locals(std::move(locals_before));
                    local_has = std::move(local_has_before);
                    return err;
                }
            }

            lctx.set_locals(std::move(locals_before));
            local_has = std::move(local_has_before);

            // Merge output object states via z3::ite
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
                        mark_inexact("Incompatible value sorts across core.control.if branches for field '" +
                                     k + "'");
                        return "Incompatible value sorts across core.control.if branches for field '" +
                               k + "'";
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
            return std::nullopt;
        }

        // Dynamic loops / early control-flow exits: mark inexact cleanly (fail-closed -> Unknown)
        if (op == ops.ctrl_for_each ||
            (ops.lens_for_each_field != kInvalidOp && op == ops.lens_for_each_field)) {
            mark_inexact("dynamic loop operation prevented a sound proof");
            return std::nullopt;
        }

        if (op == ops.ctrl_return || op == ops.ctrl_break) {
            mark_inexact("early control-flow exit (return/break) prevented a sound proof");
            return std::nullopt;
        }

        // lite3.lens.copy_all
        if (op == ops.lens_copy_all) {
            for (const std::string& k : field_universe) {
                z3::expr oh = get_state_has_var(StateView::Old, k);
                z3::expr ov = get_state_field_var(StateView::Old, k);
                if (auto err = merge_field_into_state(state, k, oh, ov, "lite3.lens.copy_all")) {
                    return err;
                }
            }
            return std::nullopt;
        }

        // lite3.lens.copy_all_except
        if (op == ops.lens_copy_all_except) {
            const AttrEntry* ka = nv.find_attr_hashed(kHashKeys, "keys");
            if (!ka || !ka->value.is_list()) {
                return "lite3.lens.copy_all_except missing list 'keys'";
            }
            const ValueList& excluded = ka->value.as_list();
            for (const std::string& k : field_universe) {
                if (key_excluded(k, excluded)) {
                    continue;
                }
                z3::expr oh = get_state_has_var(StateView::Old, k);
                z3::expr ov = get_state_field_var(StateView::Old, k);
                if (auto err = merge_field_into_state(state, k, oh, ov, "lite3.lens.copy_all_except")) {
                    return err;
                }
            }
            return std::nullopt;
        }

        // lite3.lens.copy_field
        if (op == ops.lens_copy_field) {
            const AttrEntry* sa = nv.find_attr_hashed(kHashSrc, "src");
            if (!sa || sa->value.type_id() != kTypeString) {
                return "lite3.lens.copy_field missing string 'src'";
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
                return std::nullopt;
            }
            std::string dst(dst_sv);
            z3::expr oh = get_state_has_var(StateView::Old, src);
            z3::expr ov = get_state_field_var(StateView::Old, src);
            return merge_field_into_state(state, dst, oh, ov, "lite3.lens.copy_field");
        }

        // lite3.lens.set
        if (op == ops.lens_set) {
            const AttrEntry* ka = nv.find_attr_hashed(kHashKey, "key");
            if (!ka || ka->value.type_id() != kTypeString || ch.empty()) {
                return "lite3.lens.set missing 'key' or value expression";
            }
            const std::string_view key_sv = ka->value.as_string_view();
            if (key_sv.find('.') != std::string_view::npos) {
                mark_inexact("lite3.lens.set with dotted key '" + std::string(key_sv) +
                             "' writes a flat top-level key rather than a nested object");
                return std::nullopt;
            }
            // Direct core.literal.null -> clears field (validate_shape treats Null as missing)
            if (ch[0] < mod.nodes.size() && mod.nodes[ch[0]].op == ops.lit_null) {
                erase_key_and_children(state, key_sv);
                return std::nullopt;
            }
            auto r = lower_expr_checked(mod, ch[0], ops, lctx);
            if (!r.ok()) return r.error;
            std::string has_err;
            auto val_has = compute_expr_has(mod, ch[0], ops, lctx, has_err);
            if (!val_has) return has_err;

            std::string key(key_sv);
            field_universe.insert(key);
            erase_key_and_children(state, key);
            state.emplace(std::move(key), SymbolicField{std::move(*val_has), *r.expr});
            return std::nullopt;
        }

        // lite3.lens.set_if_missing
        if (op == ops.lens_set_if_missing) {
            const AttrEntry* ka = nv.find_attr_hashed(kHashKey, "key");
            if (!ka || ka->value.type_id() != kTypeString || ch.empty()) {
                return "lite3.lens.set_if_missing missing 'key' or value expression";
            }
            const std::string_view key_sv = ka->value.as_string_view();
            if (key_sv.find('.') != std::string_view::npos) {
                mark_inexact("lite3.lens.set_if_missing with dotted key '" + std::string(key_sv) +
                             "' writes a flat top-level key rather than a nested object");
                return std::nullopt;
            }
            // Direct core.literal.null -> no-op on presence
            if (ch[0] < mod.nodes.size() && mod.nodes[ch[0]].op == ops.lit_null) {
                return std::nullopt;
            }
            auto r = lower_expr_checked(mod, ch[0], ops, lctx);
            if (!r.ok()) return r.error;
            std::string has_err;
            auto val_has = compute_expr_has(mod, ch[0], ops, lctx, has_err);
            if (!val_has) return has_err;

            std::string key(key_sv);
            field_universe.insert(key);
            auto it = state.find(key);
            if (it == state.end()) {
                state.emplace(std::move(key), SymbolicField{std::move(*val_has), *r.expr});
            } else {
                auto aligned = align_ite_branches(zctx, it->second.val, *r.expr);
                if (!aligned) {
                    mark_inexact("Incompatible sorts in lite3.lens.set_if_missing for key '" + key + "'");
                    return "Incompatible sorts in lite3.lens.set_if_missing for key '" + key + "'";
                }
                z3::expr nh = it->second.has || (*val_has);
                z3::expr nv_expr = z3::ite(it->second.has, aligned->first, aligned->second);
                it->second = SymbolicField{std::move(nh), std::move(nv_expr)};
            }
            return std::nullopt;
        }

        // lite3.lens.drop
        if (op == ops.lens_drop) {
            const AttrEntry* ka = nv.find_attr_hashed(kHashKey, "key");
            if (!ka || ka->value.type_id() != kTypeString) {
                return "lite3.lens.drop missing string 'key'";
            }
            erase_key_and_children(state, ka->value.as_string_view());
            return std::nullopt;
        }

        // lite3.lens.mask (never fabricates missing fields!)
        if (op == ops.lens_mask) {
            const AttrEntry* ka = nv.find_attr_hashed(kHashKey, "key");
            if (!ka || ka->value.type_id() != kTypeString || ch.empty()) {
                return "lite3.lens.mask missing 'key' or replacement expression";
            }
            const std::string_view key_sv = ka->value.as_string_view();
            if (key_sv.find('.') != std::string_view::npos) {
                mark_inexact("lite3.lens.mask with dotted key '" + std::string(key_sv) +
                             "' targets a flat top-level key rather than a nested object");
                return std::nullopt;
            }
            auto it = state.find(key_sv);
            if (it == state.end()) {
                return std::nullopt;
            }
            // Direct core.literal.null -> clears field when present
            if (ch[0] < mod.nodes.size() && mod.nodes[ch[0]].op == ops.lit_null) {
                erase_key_and_children(state, key_sv);
                return std::nullopt;
            }
            auto r = lower_expr_checked(mod, ch[0], ops, lctx);
            if (!r.ok()) return r.error;
            std::string has_err;
            auto val_has = compute_expr_has(mod, ch[0], ops, lctx, has_err);
            if (!val_has) return has_err;

            auto aligned = align_ite_branches(zctx, *r.expr, it->second.val);
            if (!aligned) {
                mark_inexact("Incompatible sorts in lite3.lens.mask for key '" + std::string(key_sv) + "'");
                return "Incompatible sorts in lite3.lens.mask for key '" + std::string(key_sv) + "'";
            }
            z3::expr nh = it->second.has && (*val_has);
            z3::expr nv_expr = z3::ite(it->second.has, aligned->first, aligned->second);
            it->second = SymbolicField{std::move(nh), std::move(nv_expr)};
            return std::nullopt;
        }

        // lite3.lens.rename
        if (op == ops.lens_rename) {
            const AttrEntry* fa = nv.find_attr_hashed(kHashFrom, "from");
            const AttrEntry* ta = nv.find_attr_hashed(kHashTo, "to");
            if (!fa || !ta || fa->value.type_id() != kTypeString || ta->value.type_id() != kTypeString) {
                return "lite3.lens.rename missing 'from' or 'to'";
            }
            const std::string_view from = fa->value.as_string_view();
            const std::string_view to = ta->value.as_string_view();
            if (from == to) {
                return std::nullopt;
            }
            if (from.find('.') != std::string_view::npos || to.find('.') != std::string_view::npos ||
                has_child_keys_in_universe(from) || has_child_keys_in_universe(to)) {
                mark_inexact("lite3.lens.rename involving dotted/nested keys is not modeled exactly");
                return std::nullopt;
            }
            auto it_from = state.find(from);
            if (it_from == state.end()) {
                return std::nullopt;
            }
            SymbolicField moved = it_from->second;
            state.erase(it_from);
            return merge_field_into_state(state, std::string(to), moved.has, moved.val, "lite3.lens.rename");
        }

        // Any other unrecognized statement op -> fail-closed Error
        std::string op_name = (op < lctx.schema().ops().size())
                                  ? lctx.schema().op_def(op).name
                                  : ("op#" + std::to_string(op));
        return "Unsupported statement op in Z3 lens execution: " + op_name;
    }

    // Connects symbolic lens output `post_state` to canonical `new.*` / `new.has.*` variables,
    // appending any runtime TypeMismatch violations into `post_checks`.
    void bind_post_state_to_new_vars(const SymbolicStateMap& post_state,
                                     z3::solver& solver,
                                     z3::expr_vector& post_checks) {
        std::set<std::string, std::less<>> all_keys = field_universe;
        for (const auto& [k, _] : post_state) {
            all_keys.insert(k);
        }

        for (const std::string& k : all_keys) {
            z3::expr new_h = get_state_has_var(StateView::New, k);
            auto it = post_state.find(k);
            if (it == post_state.end()) {
                solver.add(new_h == zctx.bool_val(false));
                continue;
            }

            solver.add(new_h == it->second.has);
            const z3::expr& pval = it->second.val;

            auto spec_it = new_field_specs.find(k);
            if (spec_it != new_field_specs.end()) {
                const FieldSpec& fs = *spec_it->second;
                const TypeId expected = effective_field_type(fs);
                bool compatible = false;
                z3::expr aligned_val = pval;
                TypeId var_type = expected;

                switch (expected) {
                    case kTypeBool:
                        compatible = pval.is_bool();
                        break;
                    case kTypeInt64:
                        compatible = pval.is_int();
                        break;
                    case kTypeFloat64:
                        if (pval.is_real()) {
                            compatible = true;
                        } else if (pval.is_int()) {
                            compatible = true;
                            aligned_val = z3::to_real(pval);
                        }
                        break;
                    case kTypeString:
                        compatible = is_string_expr(pval);
                        break;
                    case kTypeBytes:
                    case kTypeMap:
                    case kTypeList:
                        compatible = expr_matches_type(pval, expected);
                        break;
                    case kTypeAny:
                        if (!fs.enum_values.empty()) {
                            compatible = is_string_expr(pval);
                            var_type = kTypeString;
                        } else {
                            compatible = true;
                            var_type = type_from_z3_expr(pval);
                        }
                        break;
                    default:
                        compatible = pval.is_int();
                        var_type = kTypeInt64;
                        break;
                }

                if (compatible) {
                    if (expected == kTypeAny && is_known_field_type(var_type)) {
                        new_field_types.insert_or_assign(k, var_type);
                    }
                    z3::expr new_v = get_state_field_var(StateView::New, k, var_type);
                    solver.add(new_v == aligned_val);
                } else {
                    // Runtime validate_shape rejects type mismatch whenever field is present.
                    post_checks.push_back(!it->second.has);
                }
            } else {
                const TypeId var_type = type_from_z3_expr(pval);
                if (is_known_field_type(var_type)) {
                    new_field_types.insert_or_assign(k, var_type);
                }
                z3::expr new_v = get_state_field_var(StateView::New, k, var_type);
                solver.add(new_v == pval);
            }
        }
    }

    // ------------------------------------------------------------------------
    // Model Extraction & Shared Solver Helper
    // ------------------------------------------------------------------------

    [[nodiscard]] ActiveCounterexample extract_counterexample(const z3::model& m) const {
        ActiveCounterexample cex;
        for (const auto& [name, expr] : all_vars) {
            z3::expr val = m.eval(expr, true);
            if (val.is_string_value()) {
                cex.assignments.insert_or_assign(name, val.get_string());
            } else if (val.is_bool()) {
                cex.assignments.insert_or_assign(name, val.is_true() ? "true" : "false");
            } else {
                cex.assignments.insert_or_assign(name, val.to_string());
            }
        }
        for (auto& [k, v] : lctx_old.extract_model(m)) {
            cex.assignments.emplace(std::move(k), std::move(v));
        }
        for (auto& [k, v] : lctx_new.extract_model(m)) {
            cex.assignments.emplace(std::move(k), std::move(v));
        }
        return cex;
    }

    [[nodiscard]] ActiveProofResult solve_implication(z3::solver& solver,
                                                      std::string proven_msg,
                                                      std::string cex_msg) const {
        if (!exact) {
            return ActiveProofResult{
                ActiveProofStatus::Unknown,
                std::nullopt,
                inexact_reason.empty()
                    ? "Inexact symbolic model prevented a sound proof"
                    : ("Inexact symbolic model: " + inexact_reason),
                false,
            };
        }

        const z3::check_result cr = solver.check();
        if (cr == z3::unsat) {
            return ActiveProofResult{
                ActiveProofStatus::Proven,
                std::nullopt,
                std::move(proven_msg),
                true,
            };
        }
        if (cr == z3::sat) {
            return ActiveProofResult{
                ActiveProofStatus::Counterexample,
                extract_counterexample(solver.get_model()),
                std::move(cex_msg),
                true,
            };
        }
        return ActiveProofResult{
            ActiveProofStatus::Unknown,
            std::nullopt,
            solver.reason_unknown(),
            true,
        };
    }
};

// ============================================================================
// SymbolicActiveEnv Public Methods
// ============================================================================

z3::context& SymbolicActiveEnv::z3_ctx() noexcept {
    return impl_->zctx;
}

z3::expr SymbolicActiveEnv::field(std::string_view name) {
    return impl_->get_state_field_var(
        impl_->single_state_mode ? StateView::Self : StateView::Old, name);
}

z3::expr SymbolicActiveEnv::has_field(std::string_view name) {
    return impl_->get_state_has_var(
        impl_->single_state_mode ? StateView::Self : StateView::Old, name);
}

z3::expr SymbolicActiveEnv::old_field(std::string_view name) {
    return impl_->get_state_field_var(StateView::Old, name);
}

z3::expr SymbolicActiveEnv::old_has(std::string_view name) {
    return impl_->get_state_has_var(StateView::Old, name);
}

z3::expr SymbolicActiveEnv::new_field(std::string_view name) {
    return impl_->get_state_field_var(StateView::New, name);
}

z3::expr SymbolicActiveEnv::new_has(std::string_view name) {
    return impl_->get_state_has_var(StateView::New, name);
}

z3::expr SymbolicActiveEnv::ctx_field(std::string_view name, TypeId type) {
    return impl_->get_ctx_var(name, type);
}

z3::expr SymbolicActiveEnv::eval_property(std::string_view prop_name) {
    return impl_->lower_named_property(
        prop_name, impl_->single_state_mode ? StateView::Self : StateView::Old);
}

z3::expr SymbolicActiveEnv::eval_old_property(std::string_view prop_name) {
    return impl_->lower_named_property(prop_name, StateView::Old);
}

z3::expr SymbolicActiveEnv::eval_new_property(std::string_view prop_name) {
    return impl_->lower_named_property(prop_name, StateView::New);
}

// ============================================================================
// ActiveTypeVerifier Proof Queries
// ============================================================================

ActiveProofResult ActiveTypeVerifier::check_satisfiable(const ActiveType& type) const {
    if (!type.schema()) {
        return make_error_result("ActiveType has null schema");
    }
    try {
        z3::context zctx;
        SymbolicActiveEnv::Impl impl(zctx, type, type, true);
        if (auto err = impl.inline_and_prescan_all_props(type, StateView::Self, false)) {
            return make_error_result(*err, impl.exact);
        }

        std::vector<NamedAst> invs;
        if (auto err = impl.inline_named_list(type.flattened_def().invariants, "invariant", false, invs)) {
            return make_error_result(*err, impl.exact);
        }
        std::vector<SymbolicActiveEnv::Impl::PrescanItem> prescan_items;
        prescan_items.reserve(invs.size());
        for (const NamedAst& inv : invs) {
            prescan_items.push_back({&inv.mod, &impl.old_ops, StateView::Self});
        }
        impl.prescan_batch(prescan_items);

        z3::expr_vector constraints(zctx);
        impl.collect_shape_axioms(type, StateView::Self, constraints);
        if (auto err = impl.lower_named_bool_list(invs, "invariant", StateView::Self, false, constraints)) {
            return make_error_result(*err, impl.exact);
        }

        if (!impl.exact) {
            return ActiveProofResult{
                ActiveProofStatus::Unknown,
                std::nullopt,
                impl.inexact_reason.empty()
                    ? "Satisfiability check is inconclusive due to unmodeled operations"
                    : ("Inexact symbolic model: " + impl.inexact_reason),
                false,
            };
        }

        z3::solver solver(zctx);
        configure_solver(zctx, solver, timeout_ms_);
        for (unsigned i = 0; i < constraints.size(); ++i) {
            solver.add(constraints[i]);
        }

        const z3::check_result cr = solver.check();
        if (cr == z3::sat) {
            return ActiveProofResult{
                ActiveProofStatus::Proven,
                std::nullopt,
                "ActiveType constraints are satisfiable",
                true,
            };
        }
        if (cr == z3::unsat) {
            return ActiveProofResult{
                ActiveProofStatus::Counterexample,
                std::nullopt,
                "Contradictory ActiveType constraints: unsatisfiable",
                true,
            };
        }
        return ActiveProofResult{
            ActiveProofStatus::Unknown,
            std::nullopt,
            solver.reason_unknown(),
            true,
        };
    } catch (const z3::exception& e) {
        return make_error_result(std::string("Z3 exception: ") + e.msg());
    } catch (const std::exception& e) {
        return make_error_result(e.what());
    } catch (...) {
        return make_error_result("Unknown exception during Z3 satisfiability check");
    }
}

ActiveProofResult ActiveTypeVerifier::prove_invariant_implies(
    const ActiveType& type,
    const PropertyFn& prop_fn) const {
    if (!type.schema()) {
        return make_error_result("ActiveType has null schema");
    }
    if (!prop_fn) {
        return make_error_result("Null property callback");
    }
    try {
        z3::context zctx;
        SymbolicActiveEnv::Impl impl(zctx, type, type, true);
        if (auto err = impl.inline_and_prescan_all_props(type, StateView::Self, false)) {
            return make_error_result(*err, impl.exact);
        }

        std::vector<NamedAst> invs;
        if (auto err = impl.inline_named_list(type.flattened_def().invariants, "invariant", false, invs)) {
            return make_error_result(*err, impl.exact);
        }
        std::vector<SymbolicActiveEnv::Impl::PrescanItem> prescan_items;
        prescan_items.reserve(invs.size());
        for (const NamedAst& inv : invs) {
            prescan_items.push_back({&inv.mod, &impl.old_ops, StateView::Self});
        }
        impl.prescan_batch(prescan_items);

        z3::expr_vector premises(zctx);
        impl.collect_shape_axioms(type, StateView::Self, premises);
        if (auto err = impl.lower_named_bool_list(invs, "invariant", StateView::Self, false, premises)) {
            return make_error_result(*err, impl.exact);
        }

        SymbolicActiveEnv env(&impl);
        z3::expr goal = smt::coerce_to_bool(zctx, prop_fn(env));

        z3::solver solver(zctx);
        configure_solver(zctx, solver, timeout_ms_);
        for (unsigned i = 0; i < premises.size(); ++i) {
            solver.add(premises[i]);
        }
        solver.add(!goal);

        return impl.solve_implication(
            solver,
            "Property is implied by ActiveType shape and invariants",
            "Counterexample found violating property under ActiveType invariants");
    } catch (const z3::exception& e) {
        return make_error_result(std::string("Z3 exception: ") + e.msg());
    } catch (const std::exception& e) {
        return make_error_result(e.what());
    } catch (...) {
        return make_error_result("Unknown exception during Z3 invariant proof");
    }
}

ActiveProofResult ActiveTypeVerifier::prove_transition_property(
    const ActiveType& type,
    const PropertyFn& prop_fn) const {
    if (!type.schema()) {
        return make_error_result("ActiveType has null schema");
    }
    if (!prop_fn) {
        return make_error_result("Null property callback");
    }
    try {
        z3::context zctx;
        SymbolicActiveEnv::Impl impl(zctx, type, type, false);
        if (auto err = impl.inline_and_prescan_all_props(type, StateView::Old, false)) {
            return make_error_result(*err, impl.exact);
        }

        std::vector<NamedAst> invs;
        std::vector<NamedAst> guards;
        if (auto err = impl.inline_named_list(type.flattened_def().invariants, "invariant", false, invs)) {
            return make_error_result(*err, impl.exact);
        }
        if (auto err = impl.inline_named_list(type.flattened_def().transition_guards, "transition guard", false, guards)) {
            return make_error_result(*err, impl.exact);
        }

        std::vector<SymbolicActiveEnv::Impl::PrescanItem> prescan_items;
        prescan_items.reserve(invs.size() * 2 + guards.size());
        for (const NamedAst& inv : invs) {
            prescan_items.push_back({&inv.mod, &impl.old_ops, StateView::Old});
            prescan_items.push_back({&inv.mod, &impl.old_ops, StateView::New});
        }
        for (const NamedAst& g : guards) {
            prescan_items.push_back({&g.mod, &impl.old_ops, StateView::New});
        }
        impl.prescan_batch(prescan_items);

        z3::expr_vector premises(zctx);
        impl.collect_shape_axioms(type, StateView::Old, premises);
        if (auto err = impl.lower_named_bool_list(invs, "invariant", StateView::Old, false, premises)) {
            return make_error_result(*err, impl.exact);
        }
        impl.collect_shape_axioms(type, StateView::New, premises);
        if (auto err = impl.lower_named_bool_list(invs, "invariant", StateView::New, false, premises)) {
            return make_error_result(*err, impl.exact);
        }
        if (auto err = impl.lower_named_bool_list(guards, "transition guard", StateView::New, false, premises)) {
            return make_error_result(*err, impl.exact);
        }

        SymbolicActiveEnv env(&impl);
        z3::expr goal = smt::coerce_to_bool(zctx, prop_fn(env));

        z3::solver solver(zctx);
        configure_solver(zctx, solver, timeout_ms_);
        for (unsigned i = 0; i < premises.size(); ++i) {
            solver.add(premises[i]);
        }
        solver.add(!goal);

        return impl.solve_implication(
            solver,
            "Transition property is implied by ActiveType invariants and guards",
            "Counterexample found violating transition property");
    } catch (const z3::exception& e) {
        return make_error_result(std::string("Z3 exception: ") + e.msg());
    } catch (const std::exception& e) {
        return make_error_result(e.what());
    } catch (...) {
        return make_error_result("Unknown exception during Z3 transition property proof");
    }
}

ActiveProofResult ActiveTypeVerifier::prove_method_preserves_invariants(
    const ActiveType& type,
    std::string_view method_name) const {
    if (!type.schema()) {
        return make_error_result("ActiveType has null schema");
    }

    const ActiveMethodDef* method = nullptr;
    for (const ActiveMethodDef& m : type.flattened_def().methods) {
        if (m.name == method_name) {
            method = &m;
            break;
        }
    }
    if (!method) {
        return make_error_result("Method '" + std::string(method_name) + "' not found in " +
                                 type.qualified_name());
    }
    if (!method->body || method->body->roots.empty()) {
        return make_error_result("Method '" + std::string(method_name) + "' has empty body AST");
    }

    try {
        z3::context zctx;
        SymbolicActiveEnv::Impl impl(zctx, type, type, false);

        if (auto err = impl.inline_and_prescan_all_props(type, StateView::Old, false)) {
            return make_error_result(*err, impl.exact);
        }

        std::optional<AstModule> inlined_pre;
        if (method->precondition) {
            auto r = impl.inline_for_type(*method->precondition, false);
            if (!r.ok()) {
                return make_error_result("Failed to inline precondition for '" +
                                         std::string(method_name) + "': " +
                                         format_diagnostics(r.diagnostics()));
            }
            inlined_pre.emplace(std::move(r.value()));
        }

        auto body_inl = impl.inline_for_type(*method->body, false);
        if (!body_inl.ok()) {
            return make_error_result("Failed to inline body for '" + std::string(method_name) +
                                     "': " + format_diagnostics(body_inl.diagnostics()));
        }

        std::vector<NamedAst> invs;
        std::vector<NamedAst> guards;
        if (auto err = impl.inline_named_list(type.flattened_def().invariants, "invariant", false, invs)) {
            return make_error_result(*err, impl.exact);
        }
        if (auto err = impl.inline_named_list(type.flattened_def().transition_guards, "transition guard", false, guards)) {
            return make_error_result(*err, impl.exact);
        }

        // Cross-AST prescan reusing already-inlined modules
        std::vector<SymbolicActiveEnv::Impl::PrescanItem> prescan_items;
        if (inlined_pre.has_value()) {
            prescan_items.push_back({&(*inlined_pre), &impl.old_ops, StateView::Old});
        }
        prescan_items.push_back({&body_inl.value(), &impl.old_ops, StateView::Old});
        for (const NamedAst& inv : invs) {
            prescan_items.push_back({&inv.mod, &impl.old_ops, StateView::Old});
            prescan_items.push_back({&inv.mod, &impl.old_ops, StateView::New});
        }
        for (const NamedAst& g : guards) {
            prescan_items.push_back({&g.mod, &impl.old_ops, StateView::New});
        }
        impl.prescan_batch(prescan_items);

        // Pre-state assumptions: shape(old) ∧ inv(old) ∧ pre(old, ctx)
        z3::expr_vector pre_assumptions(zctx);
        impl.collect_shape_axioms(type, StateView::Old, pre_assumptions);
        if (auto err = impl.lower_named_bool_list(invs, "invariant", StateView::Old, false, pre_assumptions)) {
            return make_error_result(*err, impl.exact);
        }
        if (inlined_pre.has_value()) {
            auto pr = impl.lower_inlined_expr(*inlined_pre, StateView::Old, false);
            if (!pr.ok()) {
                return make_error_result("Failed to lower precondition for '" +
                                             std::string(method_name) + "': " + pr.error,
                                         impl.exact);
            }
            pre_assumptions.push_back(smt::coerce_to_bool(zctx, *pr.expr));
        }

        // Symbolically execute method body: old + ctx -> post_state
        SymbolicStateMap post_state;
        impl.active_view = StateView::Old;
        impl.lctx_old.set_locals({});
        impl.local_has.clear();
        if (auto err = impl.exec_lens_stmt(
                body_inl.value(), body_inl.value().roots[0], impl.old_ops, impl.lctx_old, post_state)) {
            return make_error_result(*err, impl.exact);
        }
        impl.lctx_old.set_locals({});
        impl.local_has.clear();

        z3::solver solver(zctx);
        configure_solver(zctx, solver, timeout_ms_);
        for (unsigned i = 0; i < pre_assumptions.size(); ++i) {
            solver.add(pre_assumptions[i]);
        }

        // Bind symbolic post_state to canonical new.* / new.has.* vars
        z3::expr_vector post_obligations(zctx);
        impl.bind_post_state_to_new_vars(post_state, solver, post_obligations);

        // Post-state obligations: shape(new) ∧ inv(new) ∧ guards(old, new, ctx)
        impl.collect_shape_axioms(type, StateView::New, post_obligations);
        if (auto err = impl.lower_named_bool_list(invs, "invariant", StateView::New, false, post_obligations)) {
            return make_error_result(*err, impl.exact);
        }
        if (auto err = impl.lower_named_bool_list(guards, "transition guard", StateView::New, false, post_obligations)) {
            return make_error_result(*err, impl.exact);
        }

        solver.add(!conjoin_or_true(zctx, post_obligations));

        return impl.solve_implication(
            solver,
            "Method '" + std::string(method_name) +
                "' preserves all shape constraints, invariants, and transition guards",
            "Method '" + std::string(method_name) +
                "' can violate post-state shape, invariant, or transition guard");
    } catch (const z3::exception& e) {
        return make_error_result(std::string("Z3 exception: ") + e.msg());
    } catch (const std::exception& e) {
        return make_error_result(e.what());
    } catch (...) {
        return make_error_result("Unknown exception during Z3 method verification");
    }
}

ActiveProofResult ActiveTypeVerifier::prove_migration_soundness(
    const ActiveType& v1,
    const ActiveType& v2) const {
    if (!v1.schema() || !v2.schema()) {
        return make_error_result("ActiveType has null schema");
    }

    const std::shared_ptr<const AstModule>* mig_ast = nullptr;
    for (const auto& [from_ver, ast] : v2.flattened_def().migrations) {
        if (from_ver == v1.version()) {
            mig_ast = &ast;
            break;
        }
    }
    if (!mig_ast || !(*mig_ast) || (*mig_ast)->roots.empty()) {
        return make_error_result("Migration from version '" + v1.version() + "' not found in " +
                                 v2.qualified_name());
    }

    try {
        z3::context zctx;
        SymbolicActiveEnv::Impl impl(zctx, v1, v2, false);

        if (auto err = impl.inline_and_prescan_all_props(v1, StateView::Old, false)) {
            return make_error_result(*err, impl.exact);
        }
        if (auto err = impl.inline_and_prescan_all_props(v2, StateView::New, true)) {
            return make_error_result(*err, impl.exact);
        }

        auto mig_inl = impl.inline_for_type(**mig_ast, true);
        if (!mig_inl.ok()) {
            return make_error_result("Failed to inline migration lens from '" + v1.version() +
                                     "': " + format_diagnostics(mig_inl.diagnostics()));
        }

        std::vector<NamedAst> v1_invs;
        std::vector<NamedAst> v2_invs;
        if (auto err = impl.inline_named_list(v1.flattened_def().invariants, "v1 invariant", false, v1_invs)) {
            return make_error_result(*err, impl.exact);
        }
        if (auto err = impl.inline_named_list(v2.flattened_def().invariants, "v2 invariant", true, v2_invs)) {
            return make_error_result(*err, impl.exact);
        }

        std::vector<SymbolicActiveEnv::Impl::PrescanItem> prescan_items;
        for (const NamedAst& inv : v1_invs) {
            prescan_items.push_back({&inv.mod, &impl.old_ops, StateView::Old});
        }
        prescan_items.push_back({&mig_inl.value(), &impl.new_ops, StateView::Old});
        for (const NamedAst& inv : v2_invs) {
            prescan_items.push_back({&inv.mod, &impl.new_ops, StateView::New});
        }
        impl.prescan_batch(prescan_items);

        // Pre-state assumptions: shape_v1(old) ∧ inv_v1(old)
        z3::expr_vector pre_assumptions(zctx);
        impl.collect_shape_axioms(v1, StateView::Old, pre_assumptions);
        if (auto err = impl.lower_named_bool_list(v1_invs, "v1 invariant", StateView::Old, false, pre_assumptions)) {
            return make_error_result(*err, impl.exact);
        }

        // Symbolically execute migration lens (uses v2 schema, reads from old + ctx)
        SymbolicStateMap post_state;
        impl.active_view = StateView::Old;
        impl.lctx_new.set_locals({});
        impl.local_has.clear();
        if (auto err = impl.exec_lens_stmt(
                mig_inl.value(), mig_inl.value().roots[0], impl.new_ops, impl.lctx_new, post_state)) {
            return make_error_result(*err, impl.exact);
        }
        impl.lctx_new.set_locals({});
        impl.local_has.clear();

        z3::solver solver(zctx);
        configure_solver(zctx, solver, timeout_ms_);
        for (unsigned i = 0; i < pre_assumptions.size(); ++i) {
            solver.add(pre_assumptions[i]);
        }

        // Bind post_state -> new.* / new.has.*
        z3::expr_vector post_obligations(zctx);
        impl.bind_post_state_to_new_vars(post_state, solver, post_obligations);

        // Post-state obligations: shape_v2(new) ∧ inv_v2(new)
        impl.collect_shape_axioms(v2, StateView::New, post_obligations);
        if (auto err = impl.lower_named_bool_list(v2_invs, "v2 invariant", StateView::New, true, post_obligations)) {
            return make_error_result(*err, impl.exact);
        }

        solver.add(!conjoin_or_true(zctx, post_obligations));

        return impl.solve_implication(
            solver,
            "Migration from " + v1.qualified_name() + " to " + v2.qualified_name() + " is sound",
            "Unsound migration from " + v1.qualified_name() + " to " + v2.qualified_name() +
                ": counterexample found");
    } catch (const z3::exception& e) {
        return make_error_result(std::string("Z3 exception: ") + e.msg());
    } catch (const std::exception& e) {
        return make_error_result(e.what());
    } catch (...) {
        return make_error_result("Unknown exception during Z3 migration soundness proof");
    }
}

}  // namespace dendron
