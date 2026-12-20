#include "dendron/smt_z3.hpp"

#include <cmath>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

namespace dendron::smt {

namespace {

inline constexpr uint32_t kHashValue = djb2_hash("value");
inline constexpr uint32_t kHashName = djb2_hash("name");
inline constexpr uint32_t kHashSet = djb2_hash("set");

[[nodiscard]] OpId find_op_or_invalid(const Schema& schema, std::string_view name) noexcept {
    if (auto id = schema.find_op(name)) {
        return *id;
    }
    return kInvalidOp;
}

[[nodiscard]] z3::expr real_from_f64(z3::context& ctx, double v) {
    if (!std::isfinite(v)) {
        return ctx.real_val(0);
    }
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.17g", v);
    return ctx.real_val(buf);
}

[[nodiscard]] std::optional<z3::expr> value_to_z3_literal(z3::context& ctx, const Value& v) {
    switch (v.tag()) {
        case ValueTag::Null:
            return ctx.string_val("", 0);
        case ValueTag::Bool:
            return ctx.bool_val(v.as_bool());
        case ValueTag::Int64:
            return ctx.int_val(static_cast<int64_t>(v.as_i64()));
        case ValueTag::Float64:
            return real_from_f64(ctx, v.as_f64());
        case ValueTag::StringView:
        case ValueTag::OwnedString: {
            const std::string_view sv = v.as_string_view();
            return ctx.string_val(sv.data(), static_cast<unsigned>(sv.size()));
        }
        default:
            return std::nullopt;
    }
}

[[nodiscard]] bool is_numeric(const z3::expr& e) {
    return e.is_int() || e.is_real();
}

[[nodiscard]] bool is_string_expr(const z3::expr& e) {
    return Z3_is_string_sort(e.ctx(), e.get_sort());
}

void align_numeric_sorts(z3::context& ctx, z3::expr& a, z3::expr& b) {
    if (a.is_real() || b.is_real()) {
        a = coerce_to_real(ctx, a);
        b = coerce_to_real(ctx, b);
    } else {
        a = coerce_to_int(ctx, a);
        b = coerce_to_int(ctx, b);
    }
}

[[nodiscard]] std::optional<z3::expr> make_eq_expr(z3::context& ctx,
                                                   const z3::expr& lhs_in,
                                                   const z3::expr& rhs_in) {
    if (Z3_is_eq_sort(ctx, lhs_in.get_sort(), rhs_in.get_sort())) {
        return lhs_in == rhs_in;
    }
    if ((is_numeric(lhs_in) || lhs_in.is_bool()) && (is_numeric(rhs_in) || rhs_in.is_bool())) {
        z3::expr a = lhs_in;
        z3::expr b = rhs_in;
        align_numeric_sorts(ctx, a, b);
        return a == b;
    }
    return std::nullopt;
}

[[nodiscard]] z3::expr make_str_lt(z3::context& ctx, const z3::expr& a, const z3::expr& b) {
    Z3_ast r = Z3_mk_str_lt(ctx, a, b);
    ctx.check_error();
    return z3::expr(ctx, r);
}

[[nodiscard]] z3::expr make_str_le(z3::context& ctx, const z3::expr& a, const z3::expr& b) {
    Z3_ast r = Z3_mk_str_le(ctx, a, b);
    ctx.check_error();
    return z3::expr(ctx, r);
}

}  // namespace

z3::expr coerce_to_bool(z3::context& ctx, const z3::expr& e) {
    if (e.is_bool()) {
        return e;
    }
    if (e.is_int()) {
        return e != ctx.int_val(0);
    }
    if (e.is_real()) {
        return e != ctx.real_val(0);
    }
    if (is_string_expr(e)) {
        return e != ctx.string_val("", 0);
    }
    return ctx.bool_val(true);
}

z3::expr coerce_to_int(z3::context& ctx, const z3::expr& e) {
    if (e.is_int()) {
        return e;
    }
    if (e.is_bool()) {
        return z3::ite(e, ctx.int_val(1), ctx.int_val(0));
    }
    if (e.is_real()) {
        Z3_ast r = Z3_mk_real2int(ctx, e);
        ctx.check_error();
        return z3::expr(ctx, r);
    }
    return ctx.int_val(0);
}

z3::expr coerce_to_real(z3::context& ctx, const z3::expr& e) {
    if (e.is_real()) {
        return e;
    }
    if (e.is_int()) {
        return z3::to_real(e);
    }
    if (e.is_bool()) {
        return z3::ite(e, ctx.real_val(1), ctx.real_val(0));
    }
    return ctx.real_val(0);
}

z3::expr glob_to_z3_in_re(z3::context& ctx,
                          const z3::expr& str_expr,
                          std::string_view pattern) {
    z3::sort str_sort = ctx.string_sort();
    z3::sort re_s = ctx.re_sort(str_sort);
    z3::expr any_str = z3::re_full(re_s);
    z3::expr any_char = z3::range(ctx.string_val("\x01", 1), ctx.string_val("\x7f", 1));

    z3::expr_vector parts(ctx);
    std::string lit;
    bool prev_star = false;

    auto flush_lit = [&]() {
        if (!lit.empty()) {
            parts.push_back(z3::to_re(ctx.string_val(lit.data(), static_cast<unsigned>(lit.size()))));
            lit.clear();
        }
    };

    for (char ch : pattern) {
        if (ch == '*') {
            flush_lit();
            if (!prev_star) {
                parts.push_back(any_str);
                prev_star = true;
            }
        } else if (ch == '?') {
            flush_lit();
            parts.push_back(any_char);
            prev_star = false;
        } else {
            lit.push_back(ch);
            prev_star = false;
        }
    }
    flush_lit();

    if (parts.empty()) {
        return str_expr == ctx.string_val("", 0);
    }
    z3::expr re = (parts.size() == 1) ? parts[0] : z3::concat(parts);
    return z3::in_re(str_expr, re);
}

z3::expr csv_contains_to_z3_in_re(z3::context& ctx,
                                  const z3::expr& csv_expr,
                                  std::string_view needle) {
    if (needle.empty() || needle.front() == ' ' || needle.back() == ' ' ||
        needle.find(',') != std::string_view::npos) {
        return ctx.bool_val(false);
    }

    z3::sort str_sort = ctx.string_sort();
    z3::sort re_s = ctx.re_sort(str_sort);
    z3::expr any_str = z3::re_full(re_s);
    z3::expr comma = z3::to_re(ctx.string_val(",", 1));
    z3::expr spaces = z3::star(z3::to_re(ctx.string_val(" ", 1)));
    z3::expr needle_re = z3::to_re(ctx.string_val(needle.data(), static_cast<unsigned>(needle.size())));

    z3::expr_vector tok_parts(ctx);
    tok_parts.push_back(spaces);
    tok_parts.push_back(needle_re);
    tok_parts.push_back(spaces);
    z3::expr tok = z3::concat(tok_parts);

    z3::expr left = z3::option(z3::concat(any_str, comma));
    z3::expr right = z3::option(z3::concat(comma, any_str));

    z3::expr_vector full_parts(ctx);
    full_parts.push_back(left);
    full_parts.push_back(tok);
    full_parts.push_back(right);
    return z3::in_re(csv_expr, z3::concat(full_parts));
}

Z3LoweringContext::Z3LoweringContext(z3::context& z3_ctx, const Schema& schema)
    : z3_ctx_(z3_ctx), schema_(schema) {
    op_lit_null_ = find_op_or_invalid(schema, "core.literal.null");
    op_lit_bool_ = find_op_or_invalid(schema, "core.literal.bool");
    op_lit_i64_ = find_op_or_invalid(schema, "core.literal.i64");
    op_lit_f64_ = find_op_or_invalid(schema, "core.literal.f64");
    op_lit_str_ = find_op_or_invalid(schema, "core.literal.str");
    op_lit_list_ = find_op_or_invalid(schema, "core.literal.list");

    op_all_of_ = find_op_or_invalid(schema, "core.logic.all_of");
    op_any_of_ = find_op_or_invalid(schema, "core.logic.any_of");
    op_not_ = find_op_or_invalid(schema, "core.logic.not");
    op_ite_ = find_op_or_invalid(schema, "core.logic.ite");

    op_eq_ = find_op_or_invalid(schema, "core.cmp.eq");
    op_neq_ = find_op_or_invalid(schema, "core.cmp.neq");
    op_lt_ = find_op_or_invalid(schema, "core.cmp.lt");
    op_lte_ = find_op_or_invalid(schema, "core.cmp.lte");
    op_gt_ = find_op_or_invalid(schema, "core.cmp.gt");
    op_gte_ = find_op_or_invalid(schema, "core.cmp.gte");
    op_in_ = find_op_or_invalid(schema, "core.cmp.in");
    op_prefix_ = find_op_or_invalid(schema, "core.cmp.prefix");
    op_between_ = find_op_or_invalid(schema, "core.cmp.between");

    op_add_ = find_op_or_invalid(schema, "core.arith.add");
    op_sub_ = find_op_or_invalid(schema, "core.arith.sub");
    op_mul_ = find_op_or_invalid(schema, "core.arith.mul");
    op_div_ = find_op_or_invalid(schema, "core.arith.div");
    op_neg_ = find_op_or_invalid(schema, "core.arith.neg");

    op_var_ = find_op_or_invalid(schema, "core.control.var");
}

void Z3LoweringContext::bind_local(std::string name, z3::expr val) {
    locals_.insert_or_assign(std::move(name), std::move(val));
}

void Z3LoweringContext::unbind_local(const std::string& name) {
    locals_.erase(name);
}

std::optional<z3::expr> Z3LoweringContext::lookup_local(std::string_view name) const {
    auto it = locals_.find(name);
    if (it == locals_.end()) {
        return std::nullopt;
    }
    return it->second;
}

z3::expr Z3LoweringContext::bool_var(std::string_view name) {
    auto it = vars_.find(name);
    if (it != vars_.end() && it->second.is_bool()) {
        return it->second;
    }
    std::string key(name);
    z3::expr v = z3_ctx_.bool_const(key.c_str());
    vars_.insert_or_assign(std::move(key), v);
    return v;
}

z3::expr Z3LoweringContext::int_var(std::string_view name) {
    auto it = vars_.find(name);
    if (it != vars_.end() && it->second.is_int()) {
        return it->second;
    }
    std::string key(name);
    z3::expr v = z3_ctx_.int_const(key.c_str());
    vars_.insert_or_assign(std::move(key), v);
    return v;
}

z3::expr Z3LoweringContext::real_var(std::string_view name) {
    auto it = vars_.find(name);
    if (it != vars_.end() && it->second.is_real()) {
        return it->second;
    }
    std::string key(name);
    z3::expr v = z3_ctx_.real_const(key.c_str());
    vars_.insert_or_assign(std::move(key), v);
    return v;
}

z3::expr Z3LoweringContext::string_var(std::string_view name) {
    auto it = vars_.find(name);
    if (it != vars_.end() && is_string_expr(it->second)) {
        return it->second;
    }
    std::string key(name);
    z3::expr v = z3_ctx_.string_const(key.c_str());
    vars_.insert_or_assign(std::move(key), v);
    return v;
}

LowerResult Z3LoweringContext::lower_expr(const AstModule& mod, NodeId id) {
    const AstModule* prev = active_mod_;
    active_mod_ = &mod;
    struct Guard {
        const AstModule*& slot;
        const AstModule* prev_val;
        ~Guard() { slot = prev_val; }
    } guard{active_mod_, prev};
    return lower_expr(NodeView(&mod, id));
}

LowerResult Z3LoweringContext::lower_expr(NodeView node) {
    if (!node.valid()) {
        return LowerResult::failure(node.id(), "invalid node");
    }

    const OpId op = node.op();
    const auto children = node.children();
    const AstModule* mod = nullptr;
    // Helper to lower a child node of the same module:
    // NodeView does not expose mod_ directly, so construct sibling views via pointer arithmetic?
    // Wait: we can pass mod into an internal helper, or handle it via lower_expr(mod, id)!
    (void)mod;

    // Literals
    if (op == op_lit_null_) {
        return LowerResult::success(z3_ctx_.string_val("", 0));
    }
    if (op == op_lit_bool_) {
        const AttrEntry* a = node.find_attr_hashed(kHashValue, "value");
        if (!a || a->value.type_id() != kTypeBool) {
            return LowerResult::failure(node.id(), "core.literal.bool missing bool 'value'");
        }
        return LowerResult::success(z3_ctx_.bool_val(a->value.as_bool()));
    }
    if (op == op_lit_i64_) {
        const AttrEntry* a = node.find_attr_hashed(kHashValue, "value");
        if (!a || a->value.type_id() != kTypeInt64) {
            return LowerResult::failure(node.id(), "core.literal.i64 missing i64 'value'");
        }
        return LowerResult::success(z3_ctx_.int_val(static_cast<int64_t>(a->value.as_i64())));
    }
    if (op == op_lit_f64_) {
        const AttrEntry* a = node.find_attr_hashed(kHashValue, "value");
        if (!a || a->value.type_id() != kTypeFloat64) {
            return LowerResult::failure(node.id(), "core.literal.f64 missing f64 'value'");
        }
        return LowerResult::success(real_from_f64(z3_ctx_, a->value.as_f64()));
    }
    if (op == op_lit_str_) {
        const AttrEntry* a = node.find_attr_hashed(kHashValue, "value");
        if (!a || a->value.type_id() != kTypeString) {
            return LowerResult::failure(node.id(), "core.literal.str missing string 'value'");
        }
        const std::string_view sv = a->value.as_string_view();
        return LowerResult::success(z3_ctx_.string_val(sv.data(), static_cast<unsigned>(sv.size())));
    }

    if (op == op_var_) {
        const AttrEntry* a = node.find_attr_hashed(kHashName, "name");
        if (!a || a->value.type_id() != kTypeString) {
            return LowerResult::failure(node.id(), "core.control.var missing string 'name'");
        }
        if (auto found = lookup_local(a->value.as_string_view())) {
            return LowerResult::success(*found);
        }
        if (dialect_lowerer_) {
            if (auto custom = dialect_lowerer_(*this, node)) {
                return *custom;
            }
        }
        return LowerResult::failure(node.id(),
                                    "unbound local variable: " + std::string(a->value.as_string_view()));
    }

    // For ops with children, require active module pointer (set by lower_expr(mod, id)).
    if (active_mod_ == nullptr && !children.empty()) {
        return LowerResult::failure(node.id(), "lower_expr(NodeView) requires AstModule context");
    }

    // Logic
    if (op == op_all_of_) {
        if (children.empty()) {
            return LowerResult::success(z3_ctx_.bool_val(true));
        }
        z3::expr_vector args(z3_ctx_);
        bool uninterp = false;
        for (NodeId cid : children) {
            auto r = lower_expr(*active_mod_, cid);
            if (!r.ok()) return r;
            uninterp = uninterp || r.has_uninterpreted;
            args.push_back(coerce_to_bool(z3_ctx_, *r.expr));
        }
        return LowerResult::success(z3::mk_and(args), uninterp);
    }
    if (op == op_any_of_) {
        if (children.empty()) {
            return LowerResult::success(z3_ctx_.bool_val(false));
        }
        z3::expr_vector args(z3_ctx_);
        bool uninterp = false;
        for (NodeId cid : children) {
            auto r = lower_expr(*active_mod_, cid);
            if (!r.ok()) return r;
            uninterp = uninterp || r.has_uninterpreted;
            args.push_back(coerce_to_bool(z3_ctx_, *r.expr));
        }
        return LowerResult::success(z3::mk_or(args), uninterp);
    }
    if (op == op_not_) {
        if (children.empty()) {
            return LowerResult::failure(node.id(), "core.logic.not missing operand");
        }
        auto r = lower_expr(*active_mod_, children[0]);
        if (!r.ok()) return r;
        return LowerResult::success(!coerce_to_bool(z3_ctx_, *r.expr), r.has_uninterpreted);
    }
    if (op == op_ite_) {
        if (children.size() < 3) {
            return LowerResult::failure(node.id(), "core.logic.ite requires 3 operands");
        }
        auto cr = lower_expr(*active_mod_, children[0]);
        if (!cr.ok()) return cr;
        auto tr = lower_expr(*active_mod_, children[1]);
        if (!tr.ok()) return tr;
        auto er = lower_expr(*active_mod_, children[2]);
        if (!er.ok()) return er;
        const bool uninterp = cr.has_uninterpreted || tr.has_uninterpreted || er.has_uninterpreted;
        z3::expr tv = *tr.expr;
        z3::expr ev = *er.expr;
        if (!Z3_is_eq_sort(z3_ctx_, tv.get_sort(), ev.get_sort())) {
            align_numeric_sorts(z3_ctx_, tv, ev);
        }
        return LowerResult::success(z3::ite(coerce_to_bool(z3_ctx_, *cr.expr), tv, ev), uninterp);
    }

    // Comparisons
    if (op == op_eq_ || op == op_neq_) {
        if (children.size() < 2) {
            return LowerResult::failure(node.id(), "core.cmp.eq/neq requires 2 operands");
        }
        auto lhs = lower_expr(*active_mod_, children[0]);
        if (!lhs.ok()) return lhs;
        auto rhs = lower_expr(*active_mod_, children[1]);
        if (!rhs.ok()) return rhs;
        auto eq = make_eq_expr(z3_ctx_, *lhs.expr, *rhs.expr);
        if (!eq) {
            return LowerResult::success(z3_ctx_.bool_val(op == op_neq_),
                                        lhs.has_uninterpreted || rhs.has_uninterpreted);
        }
        return LowerResult::success(op == op_eq_ ? *eq : !(*eq),
                                    lhs.has_uninterpreted || rhs.has_uninterpreted);
    }

    if (op == op_lt_ || op == op_lte_ || op == op_gt_ || op == op_gte_) {
        if (children.size() < 2) {
            return LowerResult::failure(node.id(), "ordered comparison requires 2 operands");
        }
        auto lhs_r = lower_expr(*active_mod_, children[0]);
        if (!lhs_r.ok()) return lhs_r;
        auto rhs_r = lower_expr(*active_mod_, children[1]);
        if (!rhs_r.ok()) return rhs_r;
        const bool uninterp = lhs_r.has_uninterpreted || rhs_r.has_uninterpreted;

        z3::expr a = *lhs_r.expr;
        z3::expr b = *rhs_r.expr;
        if (is_string_expr(a) && is_string_expr(b)) {
            if (op == op_lt_) return LowerResult::success(make_str_lt(z3_ctx_, a, b), uninterp);
            if (op == op_lte_) return LowerResult::success(make_str_le(z3_ctx_, a, b), uninterp);
            if (op == op_gt_) return LowerResult::success(make_str_lt(z3_ctx_, b, a), uninterp);
            return LowerResult::success(make_str_le(z3_ctx_, b, a), uninterp);
        }

        align_numeric_sorts(z3_ctx_, a, b);
        if (op == op_lt_) return LowerResult::success(a < b, uninterp);
        if (op == op_lte_) return LowerResult::success(a <= b, uninterp);
        if (op == op_gt_) return LowerResult::success(a > b, uninterp);
        return LowerResult::success(a >= b, uninterp);
    }

    if (op == op_between_) {
        if (children.size() < 3) {
            return LowerResult::failure(node.id(), "core.cmp.between requires 3 operands");
        }
        auto val_r = lower_expr(*active_mod_, children[0]);
        if (!val_r.ok()) return val_r;
        auto lo_r = lower_expr(*active_mod_, children[1]);
        if (!lo_r.ok()) return lo_r;
        auto hi_r = lower_expr(*active_mod_, children[2]);
        if (!hi_r.ok()) return hi_r;
        const bool uninterp =
            val_r.has_uninterpreted || lo_r.has_uninterpreted || hi_r.has_uninterpreted;

        z3::expr v = *val_r.expr;
        z3::expr lo = *lo_r.expr;
        z3::expr hi = *hi_r.expr;
        if (is_string_expr(v) && is_string_expr(lo) && is_string_expr(hi)) {
            return LowerResult::success(make_str_le(z3_ctx_, lo, v) && make_str_le(z3_ctx_, v, hi),
                                        uninterp);
        }
        if (v.is_real() || lo.is_real() || hi.is_real()) {
            v = coerce_to_real(z3_ctx_, v);
            lo = coerce_to_real(z3_ctx_, lo);
            hi = coerce_to_real(z3_ctx_, hi);
        } else {
            v = coerce_to_int(z3_ctx_, v);
            lo = coerce_to_int(z3_ctx_, lo);
            hi = coerce_to_int(z3_ctx_, hi);
        }
        return LowerResult::success((v >= lo) && (v <= hi), uninterp);
    }

    if (op == op_prefix_) {
        if (children.size() < 2) {
            return LowerResult::failure(node.id(), "core.cmp.prefix requires 2 operands");
        }
        auto str_r = lower_expr(*active_mod_, children[0]);
        if (!str_r.ok()) return str_r;
        auto pref_r = lower_expr(*active_mod_, children[1]);
        if (!pref_r.ok()) return pref_r;
        if (!is_string_expr(*str_r.expr) || !is_string_expr(*pref_r.expr)) {
            return LowerResult::failure(node.id(), "core.cmp.prefix requires string operands");
        }
        // Z3 prefixof(prefix, str)
        return LowerResult::success(z3::prefixof(*pref_r.expr, *str_r.expr),
                                    str_r.has_uninterpreted || pref_r.has_uninterpreted);
    }

    if (op == op_in_) {
        if (children.empty()) {
            return LowerResult::failure(node.id(), "core.cmp.in missing lhs operand");
        }

        // First check literal 'set' attribute or literal list child.
        const Value* list_val = nullptr;
        if (const AttrEntry* set_attr = node.find_attr_hashed(kHashSet, "set")) {
            if (set_attr->value.is_list()) {
                list_val = &set_attr->value;
            }
        }
        if (list_val == nullptr && children.size() >= 2) {
            NodeView rhs_nv(active_mod_, children[1]);
            if (rhs_nv.valid() && rhs_nv.op() == op_lit_list_) {
                if (const AttrEntry* val_attr = rhs_nv.find_attr_hashed(kHashValue, "value")) {
                    if (val_attr->value.is_list()) {
                        list_val = &val_attr->value;
                    }
                }
            }
        }

        if (list_val != nullptr) {
            auto lhs_r = lower_expr(*active_mod_, children[0]);
            if (!lhs_r.ok()) return lhs_r;
            const auto& entries = list_val->as_list();
            if (!entries || entries->empty()) {
                return LowerResult::success(z3_ctx_.bool_val(false), lhs_r.has_uninterpreted);
            }
            z3::expr_vector disj(z3_ctx_);
            for (const Value& elem : *entries) {
                auto elem_z3 = value_to_z3_literal(z3_ctx_, elem);
                if (!elem_z3) continue;
                if (auto eq = make_eq_expr(z3_ctx_, *lhs_r.expr, *elem_z3)) {
                    disj.push_back(*eq);
                }
            }
            if (disj.empty()) {
                return LowerResult::success(z3_ctx_.bool_val(false), lhs_r.has_uninterpreted);
            }
            return LowerResult::success(z3::mk_or(disj), lhs_r.has_uninterpreted);
        }

        // Non-literal RHS (e.g. principal.groups): allow dialect lowerer to handle it.
        if (dialect_lowerer_) {
            if (auto custom = dialect_lowerer_(*this, node)) {
                return *custom;
            }
        }
        return LowerResult::failure(node.id(), "core.cmp.in requires literal list or dialect handler");
    }

    // Arithmetic
    if (op == op_add_ || op == op_sub_ || op == op_mul_ || op == op_div_) {
        if (children.size() < 2) {
            return LowerResult::failure(node.id(), "arithmetic binary op requires 2 operands");
        }
        auto lhs_r = lower_expr(*active_mod_, children[0]);
        if (!lhs_r.ok()) return lhs_r;
        auto rhs_r = lower_expr(*active_mod_, children[1]);
        if (!rhs_r.ok()) return rhs_r;
        const bool uninterp = lhs_r.has_uninterpreted || rhs_r.has_uninterpreted;

        z3::expr a = *lhs_r.expr;
        z3::expr b = *rhs_r.expr;
        align_numeric_sorts(z3_ctx_, a, b);

        if (op == op_add_) return LowerResult::success(a + b, uninterp);
        if (op == op_sub_) return LowerResult::success(a - b, uninterp);
        if (op == op_mul_) return LowerResult::success(a * b, uninterp);
        return LowerResult::success(a / b, uninterp);
    }

    if (op == op_neg_) {
        if (children.empty()) {
            return LowerResult::failure(node.id(), "core.arith.neg requires 1 operand");
        }
        auto op_r = lower_expr(*active_mod_, children[0]);
        if (!op_r.ok()) return op_r;
        z3::expr a = *op_r.expr;
        if (!is_numeric(a)) {
            a = coerce_to_int(z3_ctx_, a);
        }
        return LowerResult::success(-a, op_r.has_uninterpreted);
    }

    // Dialect extension hook
    if (dialect_lowerer_) {
        if (auto custom = dialect_lowerer_(*this, node)) {
            if (custom->has_uninterpreted) {
                has_uninterpreted_ = true;
            }
            return *custom;
        }
    }

    std::string op_name = (op < schema_.ops().size())
                              ? schema_.op_def(op).name
                              : ("op#" + std::to_string(op));
    return LowerResult::failure(node.id(), "unsupported op in Z3 lowering: " + op_name);
}

std::map<std::string, std::string> Z3LoweringContext::extract_model(const z3::model& m) const {
    std::map<std::string, std::string> out;
    for (const auto& [name, expr] : vars_) {
        z3::expr val = m.eval(expr, true);
        if (val.is_string_value()) {
            out.emplace(name, val.get_string());
        } else if (val.is_bool()) {
            out.emplace(name, val.is_true() ? "true" : "false");
        } else {
            out.emplace(name, val.to_string());
        }
    }
    return out;
}

}  // namespace dendron::smt
