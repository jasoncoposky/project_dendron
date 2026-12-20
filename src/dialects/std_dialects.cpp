#include "dendron/dialects.hpp"
#include "dendron/engine.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <string>

namespace dendron {

namespace {

SourceSpan node_span_or_empty(NodeView node) {
    if (const SourceSpan* sp = node.span()) {
        return *sp;
    }
    return SourceSpan{};
}

bool is_numeric_or_any(TypeId t) noexcept {
    return t == kTypeInt64 || t == kTypeFloat64 || t == kTypeAny;
}

void validate_cmp_in(NodeView node, DiagnosticSink& diags) {
    const bool has_rhs = node.children().size() >= 2;
    const AttrEntry* set_attr = node.find_attr("set");
    const bool has_set = (set_attr != nullptr && !set_attr->value.is_null());

    if (!has_rhs && !has_set) {
        diags.push_back(Diagnostic{
            Severity::Error,
            ErrorCode::DomainValidationFailed,
            "Op 'core.cmp.in' requires either 'rhs' child or 'set' attribute",
            node.id(),
            node_span_or_empty(node),
        });
    }
}

TypeId infer_arith_binary(NodeView node,
                          std::span<const TypeId> child_types,
                          DiagnosticSink& diags) {
    if (child_types.size() < 2) {
        return kTypeAny;
    }

    const TypeId lhs = child_types[0];
    const TypeId rhs = child_types[1];

    if (!is_numeric_or_any(lhs) || !is_numeric_or_any(rhs)) {
        diags.push_back(Diagnostic{
            Severity::Error,
            ErrorCode::TypeMismatch,
            "Arithmetic binary op requires numeric operands (int64 or float64)",
            node.id(),
            node_span_or_empty(node),
        });
        return kTypeAny;
    }

    if (lhs == kTypeFloat64 || rhs == kTypeFloat64) {
        return kTypeFloat64;
    }
    if (lhs == kTypeInt64 && rhs == kTypeInt64) {
        return kTypeInt64;
    }
    return kTypeAny;
}

TypeId infer_arith_unary(NodeView node,
                         std::span<const TypeId> child_types,
                         DiagnosticSink& diags) {
    if (child_types.empty()) {
        return kTypeAny;
    }

    const TypeId operand = child_types[0];
    if (!is_numeric_or_any(operand)) {
        diags.push_back(Diagnostic{
            Severity::Error,
            ErrorCode::TypeMismatch,
            "Arithmetic negation requires numeric operand (int64 or float64)",
            node.id(),
            node_span_or_empty(node),
        });
        return kTypeAny;
    }

    return operand;
}

}  // namespace

void register_core_literal(SchemaRegistry& reg) {
    auto d = reg.dialect("core.literal", 1);

    d.op("core.literal.null", NodeCategory::Expr)
        .returns(kTypeVoid);

    d.op("core.literal.bool", NodeCategory::Expr)
        .attr("value", kTypeBool, true)
        .returns(kTypeBool);

    d.op("core.literal.i64", NodeCategory::Expr)
        .attr("value", kTypeInt64, true)
        .returns(kTypeInt64);

    d.op("core.literal.f64", NodeCategory::Expr)
        .attr("value", kTypeFloat64, true)
        .returns(kTypeFloat64);

    d.op("core.literal.str", NodeCategory::Expr)
        .attr("value", kTypeString, true)
        .returns(kTypeString);

    d.op("core.literal.bytes", NodeCategory::Expr)
        .attr("value", kTypeBytes, true)
        .returns(kTypeBytes);

    d.op("core.literal.list", NodeCategory::Expr)
        .attr("value", kTypeList, true)
        .returns(kTypeList);

    d.op("core.literal.map", NodeCategory::Expr)
        .attr("value", kTypeMap, true)
        .returns(kTypeMap);
}

void register_core_logic(SchemaRegistry& reg) {
    auto d = reg.dialect("core.logic", 1);

    d.op("core.logic.all_of", NodeCategory::Expr)
        .variadic_children(1, 256, NodeCategory::Expr, kTypeBool)
        .returns(kTypeBool);

    d.op("core.logic.any_of", NodeCategory::Expr)
        .variadic_children(1, 256, NodeCategory::Expr, kTypeBool)
        .returns(kTypeBool);

    d.op("core.logic.not", NodeCategory::Expr)
        .child("operand", NodeCategory::Expr, kTypeBool)
        .returns(kTypeBool);

    d.op("core.logic.ite", NodeCategory::Expr)
        .child("cond", NodeCategory::Expr, kTypeBool)
        .child("then", NodeCategory::Expr, kTypeAny)
        .child("else", NodeCategory::Expr, kTypeAny)
        .returns(kTypeAny)
        .type_infer([](NodeView, std::span<const TypeId> ct, DiagnosticSink&) -> TypeId {
            if (ct.size() >= 3 && ct[1] == ct[2]) {
                return ct[1];
            }
            return kTypeAny;
        });
}

void register_core_cmp(SchemaRegistry& reg) {
    auto d = reg.dialect("core.cmp", 1);

    const char* binary_cmps[] = {
        "core.cmp.eq",
        "core.cmp.neq",
        "core.cmp.lt",
        "core.cmp.lte",
        "core.cmp.gt",
        "core.cmp.gte",
    };
    for (const char* name : binary_cmps) {
        d.op(name, NodeCategory::Expr)
            .child("lhs", NodeCategory::Expr, kTypeAny)
            .child("rhs", NodeCategory::Expr, kTypeAny)
            .returns(kTypeBool);
    }

    d.op("core.cmp.in", NodeCategory::Expr)
        .child("lhs", NodeCategory::Expr, kTypeAny)
        .child("rhs", NodeCategory::Expr, kTypeList, true)
        .attr("set", kTypeList, false)
        .validator(&validate_cmp_in)
        .returns(kTypeBool);

    d.op("core.cmp.prefix", NodeCategory::Expr)
        .child("str", NodeCategory::Expr, kTypeString)
        .child("prefix", NodeCategory::Expr, kTypeString)
        .returns(kTypeBool);

    d.op("core.cmp.between", NodeCategory::Expr)
        .child("val", NodeCategory::Expr, kTypeAny)
        .child("lo", NodeCategory::Expr, kTypeAny)
        .child("hi", NodeCategory::Expr, kTypeAny)
        .returns(kTypeBool);
}

void register_core_arith(SchemaRegistry& reg) {
    auto d = reg.dialect("core.arith", 1);

    const char* binary_arith[] = {
        "core.arith.add",
        "core.arith.sub",
        "core.arith.mul",
        "core.arith.div",
    };
    for (const char* name : binary_arith) {
        d.op(name, NodeCategory::Expr)
            .child("lhs", NodeCategory::Expr, kTypeAny)
            .child("rhs", NodeCategory::Expr, kTypeAny)
            .returns(kTypeAny)
            .type_infer(&infer_arith_binary);
    }

    d.op("core.arith.neg", NodeCategory::Expr)
        .child("operand", NodeCategory::Expr, kTypeAny)
        .returns(kTypeAny)
        .type_infer(&infer_arith_unary);
}

void register_core_control(SchemaRegistry& reg) {
    auto d = reg.dialect("core.control", 1);

    d.op("core.control.seq", NodeCategory::Stmt)
        .variadic_children(0, 1024, NodeCategory::Stmt, kTypeStmt)
        .returns(kTypeStmt);

    d.op("core.control.if", NodeCategory::Stmt)
        .child("cond", NodeCategory::Expr, kTypeBool)
        .child("then", NodeCategory::Stmt, kTypeStmt)
        .child("else", NodeCategory::Stmt, kTypeStmt, true)
        .returns(kTypeStmt);

    d.op("core.control.let", NodeCategory::Stmt)
        .attr("name", kTypeString, true)
        .child("init", NodeCategory::Expr, kTypeAny)
        .returns(kTypeStmt);

    d.op("core.control.var", NodeCategory::Expr)
        .attr("name", kTypeString, true)
        .returns(kTypeAny);

    d.op("core.control.for_each", NodeCategory::Stmt)
        .attr("var", kTypeString, true)
        .child("iterable", NodeCategory::Expr, kTypeList)
        .child("body", NodeCategory::Stmt, kTypeStmt)
        .returns(kTypeStmt);

    d.op("core.control.return", NodeCategory::Stmt)
        .child("value", NodeCategory::Expr, kTypeAny, true)
        .returns(kTypeStmt);

    d.op("core.control.break", NodeCategory::Stmt)
        .returns(kTypeStmt);

    d.op("core.control.halt", NodeCategory::Stmt)
        .returns(kTypeStmt);

    d.op("core.control.delay", NodeCategory::Stmt)
        .attr("delay_ms", kTypeInt64, true)
        .child("body", NodeCategory::Stmt, kTypeStmt)
        .returns(kTypeStmt);
}

void register_all_core_dialects(SchemaRegistry& reg) {
    register_core_literal(reg);
    register_core_logic(reg);
    register_core_cmp(reg);
    register_core_arith(reg);
    register_core_control(reg);
}

namespace {

inline constexpr uint32_t kHashValue = djb2_hash("value");
inline constexpr uint32_t kHashSet = djb2_hash("set");
inline constexpr uint32_t kHashDelayMs = djb2_hash("delay_ms");

bool checked_add_i64(int64_t a, int64_t b, int64_t& out) noexcept {
    if (b > 0 && a > std::numeric_limits<int64_t>::max() - b) return false;
    if (b < 0 && a < std::numeric_limits<int64_t>::min() - b) return false;
    out = a + b;
    return true;
}

bool checked_sub_i64(int64_t a, int64_t b, int64_t& out) noexcept {
    if (b < 0 && a > std::numeric_limits<int64_t>::max() + b) return false;
    if (b > 0 && a < std::numeric_limits<int64_t>::min() + b) return false;
    out = a - b;
    return true;
}

bool checked_mul_i64(int64_t a, int64_t b, int64_t& out) noexcept {
    if (a == 0 || b == 0) {
        out = 0;
        return true;
    }
    if (a == -1 && b == std::numeric_limits<int64_t>::min()) return false;
    if (b == -1 && a == std::numeric_limits<int64_t>::min()) return false;
    if (a > 0) {
        if (b > 0) {
            if (a > std::numeric_limits<int64_t>::max() / b) return false;
        } else {
            if (b < std::numeric_limits<int64_t>::min() / a) return false;
        }
    } else {
        if (b > 0) {
            if (a < std::numeric_limits<int64_t>::min() / b) return false;
        } else {
            if (a < std::numeric_limits<int64_t>::max() / b) return false;
        }
    }
    out = a * b;
    return true;
}

double to_f64(const Value& v) noexcept {
    return v.type_id() == kTypeFloat64 ? v.as_f64() : static_cast<double>(v.as_i64());
}

enum class CmpKind : uint8_t { Eq, Neq, Lt, Lte, Gt, Gte };

template <CmpKind Kind>
inline bool apply_ordered_cmp(auto a, auto b) noexcept {
    if constexpr (Kind == CmpKind::Eq) return a == b;
    else if constexpr (Kind == CmpKind::Neq) return a != b;
    else if constexpr (Kind == CmpKind::Lt) return a < b;
    else if constexpr (Kind == CmpKind::Lte) return a <= b;
    else if constexpr (Kind == CmpKind::Gt) return a > b;
    else return a >= b;
}

template <CmpKind Kind>
inline bool compare_values_fast(const Value& lhs, const Value& rhs) noexcept {
    const TypeId ta = lhs.type_id();
    const TypeId tb = rhs.type_id();

    if (ta == tb) [[likely]] {
        if (ta == kTypeString) {
            return apply_ordered_cmp<Kind>(lhs.as_string_view(), rhs.as_string_view());
        }
        if (ta == kTypeInt64) {
            return apply_ordered_cmp<Kind>(lhs.as_i64(), rhs.as_i64());
        }
        if (ta == kTypeFloat64) {
            return apply_ordered_cmp<Kind>(lhs.as_f64(), rhs.as_f64());
        }
        if (ta == kTypeBool) {
            return apply_ordered_cmp<Kind>(lhs.as_bool(), rhs.as_bool());
        }
    } else if ((ta == kTypeInt64 || ta == kTypeFloat64) &&
               (tb == kTypeInt64 || tb == kTypeFloat64)) {
        return apply_ordered_cmp<Kind>(to_f64(lhs), to_f64(rhs));
    }

    const int cmp = Value::compare(lhs, rhs);
    return apply_ordered_cmp<Kind>(cmp, 0);
}

bool compare_values(const Value& lhs, const Value& rhs, CmpKind kind) noexcept {
    switch (kind) {
        case CmpKind::Eq:  return compare_values_fast<CmpKind::Eq>(lhs, rhs);
        case CmpKind::Neq: return compare_values_fast<CmpKind::Neq>(lhs, rhs);
        case CmpKind::Lt:  return compare_values_fast<CmpKind::Lt>(lhs, rhs);
        case CmpKind::Lte: return compare_values_fast<CmpKind::Lte>(lhs, rhs);
        case CmpKind::Gt:  return compare_values_fast<CmpKind::Gt>(lhs, rhs);
        case CmpKind::Gte: return compare_values_fast<CmpKind::Gte>(lhs, rhs);
    }
    return false;
}

// ============================================================================
// core.literal handlers
// ============================================================================

Value handle_literal_null(ExecContext& /*ctx*/, NodeView /*node*/) {
    return Value::null();
}

Value handle_literal_value(ExecContext& ctx, NodeView node) {
    const auto a = node.attrs();
    if (a.size() == 1 && a[0].key_hash == kHashValue) [[likely]] {
        return a[0].value;
    }
    const AttrEntry* attr = node.find_attr_hashed(kHashValue, "value");
    if (attr == nullptr) [[unlikely]] {
        ctx.set_error(ErrorCode::MissingRequiredAttr, node.id());
        return Value::null();
    }
    return attr->value;
}

// ============================================================================
// core.logic handlers
// ============================================================================

Value handle_logic_all_of(ExecContext& ctx, NodeView node) {
    for (NodeId cid : node.children()) {
        const Value v = ctx.eval_expr(cid);
        if (ctx.has_error()) {
            return Value::null();
        }
        if (v.type_id() != kTypeBool) {
            ctx.set_error(ErrorCode::TypeMismatch, node.id());
            return Value::null();
        }
        if (!v.as_bool()) {
            return Value::from_bool(false);
        }
    }
    return Value::from_bool(true);
}

Value handle_logic_any_of(ExecContext& ctx, NodeView node) {
    for (NodeId cid : node.children()) {
        const Value v = ctx.eval_expr(cid);
        if (ctx.has_error()) {
            return Value::null();
        }
        if (v.type_id() != kTypeBool) {
            ctx.set_error(ErrorCode::TypeMismatch, node.id());
            return Value::null();
        }
        if (v.as_bool()) {
            return Value::from_bool(true);
        }
    }
    return Value::from_bool(false);
}

Value handle_logic_not(ExecContext& ctx, NodeView node) {
    const auto children = node.children();
    if (children.empty()) {
        ctx.set_error(ErrorCode::ArityMismatch, node.id());
        return Value::null();
    }
    const Value v = ctx.eval_expr(children[0]);
    if (ctx.has_error()) {
        return Value::null();
    }
    if (v.type_id() != kTypeBool) {
        ctx.set_error(ErrorCode::TypeMismatch, node.id());
        return Value::null();
    }
    return Value::from_bool(!v.as_bool());
}

Value handle_logic_ite(ExecContext& ctx, NodeView node) {
    const auto children = node.children();
    if (children.size() < 3) {
        ctx.set_error(ErrorCode::ArityMismatch, node.id());
        return Value::null();
    }
    const Value cond = ctx.eval_expr(children[0]);
    if (ctx.has_error()) {
        return Value::null();
    }
    if (cond.type_id() != kTypeBool) {
        ctx.set_error(ErrorCode::TypeMismatch, node.id());
        return Value::null();
    }
    return ctx.eval_expr(cond.as_bool() ? children[1] : children[2]);
}

// ============================================================================
// core.cmp handlers
// ============================================================================

template <CmpKind Kind>
Value handle_cmp_binary(ExecContext& ctx, NodeView node) {
    const auto children = node.children();
    if (children.size() < 2) {
        ctx.set_error(ErrorCode::ArityMismatch, node.id());
        return Value::null();
    }
    const Value lhs = ctx.eval_expr(children[0]);
    if (ctx.has_error()) {
        return Value::null();
    }
    const Value rhs = ctx.eval_expr(children[1]);
    if (ctx.has_error()) {
        return Value::null();
    }
    return Value::from_bool(compare_values_fast<Kind>(lhs, rhs));
}

bool binary_search_exact(const ValueListEntries& entries, const Value& target) noexcept {
    const TypeId tt = target.type_id();
    if (tt == kTypeString) [[likely]] {
        const std::string_view key = target.as_string_view();
        const auto it = std::lower_bound(
            entries.begin(), entries.end(), key,
            [&target](const Value& elem, std::string_view k) {
                if (elem.type_id() == kTypeString) [[likely]] {
                    return elem.as_string_view() < k;
                }
                return Value::compare(elem, target) < 0;
            });
        return it != entries.end() && it->type_id() == kTypeString && it->as_string_view() == key;
    }
    if (tt == kTypeInt64) {
        const int64_t key = target.as_i64();
        const auto it = std::lower_bound(
            entries.begin(), entries.end(), key,
            [&target](const Value& elem, int64_t k) {
                if (elem.type_id() == kTypeInt64) [[likely]] {
                    return elem.as_i64() < k;
                }
                return Value::compare(elem, target) < 0;
            });
        return it != entries.end() && it->type_id() == kTypeInt64 && it->as_i64() == key;
    }
    const auto it = std::lower_bound(
        entries.begin(), entries.end(), target,
        [](const Value& elem, const Value& key) {
            return Value::compare(elem, key) < 0;
        });
    return it != entries.end() && Value::compare(*it, target) == 0;
}

Value handle_cmp_in(ExecContext& ctx, NodeView node) {
    const auto children = node.children();
    if (children.empty()) {
        ctx.set_error(ErrorCode::ArityMismatch, node.id());
        return Value::null();
    }
    const Value lhs = ctx.eval_expr(children[0]);
    if (ctx.has_error()) {
        return Value::null();
    }

    const AttrEntry* set_attr = node.find_attr_hashed(kHashSet, "set");
    if (set_attr != nullptr && !set_attr->value.is_null()) {
        if (set_attr->value.type_id() != kTypeList) {
            ctx.set_error(ErrorCode::TypeMismatch, node.id());
            return Value::null();
        }
        const ValueList& list = set_attr->value.as_list();
        if (!list || list->empty()) {
            return Value::from_bool(false);
        }
        if (lhs.type_id() == kTypeFloat64 && std::isnan(lhs.as_f64())) {
            return Value::from_bool(false);
        }
        if (list->size() <= 8) {
            for (const Value& elem : *list) {
                if (compare_values(lhs, elem, CmpKind::Eq)) {
                    return Value::from_bool(true);
                }
            }
            return Value::from_bool(false);
        }
        if (binary_search_exact(*list, lhs)) {
            return Value::from_bool(true);
        }
        if (lhs.type_id() == kTypeInt64) {
            const Value as_f = Value::from_f64(static_cast<double>(lhs.as_i64()));
            const auto it = std::lower_bound(
                list->begin(), list->end(), as_f,
                [](const Value& elem, const Value& key) {
                    return Value::compare(elem, key) < 0;
                });
            if (it != list->end() && Value::compare(*it, as_f) == 0 &&
                compare_values(lhs, *it, CmpKind::Eq)) {
                return Value::from_bool(true);
            }
        } else if (lhs.type_id() == kTypeFloat64) {
            const double d = lhs.as_f64();
            if (std::isfinite(d) && std::trunc(d) == d &&
                d >= -9223372036854775808.0 && d < 9223372036854775808.0) {
                const Value as_i = Value::from_i64(static_cast<int64_t>(d));
                if (binary_search_exact(*list, as_i)) {
                    return Value::from_bool(true);
                }
            }
        }
        return Value::from_bool(false);
    }

    if (children.size() >= 2) {
        const Value rhs = ctx.eval_expr(children[1]);
        if (ctx.has_error()) {
            return Value::null();
        }
        if (rhs.type_id() != kTypeList) {
            ctx.set_error(ErrorCode::TypeMismatch, node.id());
            return Value::null();
        }
        const ValueList& list = rhs.as_list();
        if (!list || list->empty()) {
            return Value::from_bool(false);
        }
        for (const Value& elem : *list) {
            if (compare_values(lhs, elem, CmpKind::Eq)) {
                return Value::from_bool(true);
            }
        }
        return Value::from_bool(false);
    }

    ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
    return Value::null();
}

Value handle_cmp_prefix(ExecContext& ctx, NodeView node) {
    const auto children = node.children();
    if (children.size() < 2) {
        ctx.set_error(ErrorCode::ArityMismatch, node.id());
        return Value::null();
    }
    const Value str = ctx.eval_expr(children[0]);
    if (ctx.has_error()) {
        return Value::null();
    }
    const Value prefix = ctx.eval_expr(children[1]);
    if (ctx.has_error()) {
        return Value::null();
    }
    if (str.type_id() != kTypeString || prefix.type_id() != kTypeString) {
        ctx.set_error(ErrorCode::TypeMismatch, node.id());
        return Value::null();
    }
    return Value::from_bool(str.as_string_view().starts_with(prefix.as_string_view()));
}

Value handle_cmp_between(ExecContext& ctx, NodeView node) {
    const auto children = node.children();
    if (children.size() < 3) {
        ctx.set_error(ErrorCode::ArityMismatch, node.id());
        return Value::null();
    }
    const Value val = ctx.eval_expr(children[0]);
    if (ctx.has_error()) {
        return Value::null();
    }
    const Value lo = ctx.eval_expr(children[1]);
    if (ctx.has_error()) {
        return Value::null();
    }
    const Value hi = ctx.eval_expr(children[2]);
    if (ctx.has_error()) {
        return Value::null();
    }
    return Value::from_bool(compare_values(lo, val, CmpKind::Lte) &&
                            compare_values(val, hi, CmpKind::Lte));
}

// ============================================================================
// core.arith handlers
// ============================================================================

enum class ArithKind : uint8_t { Add, Sub, Mul, Div };

template <ArithKind Kind>
Value handle_arith_binary(ExecContext& ctx, NodeView node) {
    const auto children = node.children();
    if (children.size() < 2) {
        ctx.set_error(ErrorCode::ArityMismatch, node.id());
        return Value::null();
    }
    const Value lhs = ctx.eval_expr(children[0]);
    if (ctx.has_error()) {
        return Value::null();
    }
    const Value rhs = ctx.eval_expr(children[1]);
    if (ctx.has_error()) {
        return Value::null();
    }

    const TypeId ta = lhs.type_id();
    const TypeId tb = rhs.type_id();
    if ((ta != kTypeInt64 && ta != kTypeFloat64) ||
        (tb != kTypeInt64 && tb != kTypeFloat64)) {
        ctx.set_error(ErrorCode::TypeMismatch, node.id());
        return Value::null();
    }

    if (ta == kTypeInt64 && tb == kTypeInt64) {
        const int64_t a = lhs.as_i64();
        const int64_t b = rhs.as_i64();
        int64_t out = 0;
        if constexpr (Kind == ArithKind::Add) {
            if (!checked_add_i64(a, b, out)) {
                ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
                return Value::null();
            }
            return Value::from_i64(out);
        } else if constexpr (Kind == ArithKind::Sub) {
            if (!checked_sub_i64(a, b, out)) {
                ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
                return Value::null();
            }
            return Value::from_i64(out);
        } else if constexpr (Kind == ArithKind::Mul) {
            if (!checked_mul_i64(a, b, out)) {
                ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
                return Value::null();
            }
            return Value::from_i64(out);
        } else if constexpr (Kind == ArithKind::Div) {
            if (b == 0 || (a == std::numeric_limits<int64_t>::min() && b == -1)) {
                ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
                return Value::null();
            }
            return Value::from_i64(a / b);
        }
    }

    const double a = to_f64(lhs);
    const double b = to_f64(rhs);
    if constexpr (Kind == ArithKind::Add) {
        return Value::from_f64(a + b);
    } else if constexpr (Kind == ArithKind::Sub) {
        return Value::from_f64(a - b);
    } else if constexpr (Kind == ArithKind::Mul) {
        return Value::from_f64(a * b);
    } else if constexpr (Kind == ArithKind::Div) {
        if (b == 0.0) {
            ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
            return Value::null();
        }
        return Value::from_f64(a / b);
    }
}

Value handle_arith_neg(ExecContext& ctx, NodeView node) {
    const auto children = node.children();
    if (children.empty()) {
        ctx.set_error(ErrorCode::ArityMismatch, node.id());
        return Value::null();
    }
    const Value v = ctx.eval_expr(children[0]);
    if (ctx.has_error()) {
        return Value::null();
    }
    const TypeId t = v.type_id();
    if (t == kTypeInt64) {
        const int64_t a = v.as_i64();
        if (a == std::numeric_limits<int64_t>::min()) {
            ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
            return Value::null();
        }
        return Value::from_i64(-a);
    }
    if (t == kTypeFloat64) {
        return Value::from_f64(-v.as_f64());
    }
    ctx.set_error(ErrorCode::TypeMismatch, node.id());
    return Value::null();
}

// ============================================================================
// core.control handlers
// ============================================================================

ExecSignal handle_control_seq(ExecContext& ctx, NodeView node) {
    for (NodeId cid : node.children()) {
        const ExecSignal sig = ctx.exec_stmt(cid);
        if (sig != ExecSignal::Continue) {
            return sig;
        }
    }
    return ExecSignal::Continue;
}

ExecSignal handle_control_if(ExecContext& ctx, NodeView node) {
    const auto children = node.children();
    if (children.size() < 2) {
        ctx.set_error(ErrorCode::ArityMismatch, node.id());
        return ExecSignal::Error;
    }
    const Value cond = ctx.eval_expr(children[0]);
    if (ctx.has_error()) {
        return ExecSignal::Error;
    }
    if (cond.type_id() != kTypeBool) {
        ctx.set_error(ErrorCode::TypeMismatch, node.id());
        return ExecSignal::Error;
    }
    if (cond.as_bool()) {
        return ctx.exec_stmt(children[1]);
    }
    if (children.size() >= 3) {
        return ctx.exec_stmt(children[2]);
    }
    return ExecSignal::Continue;
}

ExecSignal handle_control_let(ExecContext& ctx, NodeView node) {
    const auto children = node.children();
    if (children.empty()) {
        ctx.set_error(ErrorCode::ArityMismatch, node.id());
        return ExecSignal::Error;
    }
    const uint16_t slot = node.local_slot();
    if (slot == kInvalidSlot) {
        ctx.set_error(ErrorCode::UnboundVariable, node.id());
        return ExecSignal::Error;
    }
    Value init = ctx.eval_expr(children[0]);
    if (ctx.has_error()) {
        return ExecSignal::Error;
    }
    ctx.frame().slot(slot) = std::move(init);
    return ExecSignal::Continue;
}

Value handle_control_var(ExecContext& ctx, NodeView node) {
    const uint16_t slot = node.local_slot();
    if (slot == kInvalidSlot) {
        ctx.set_error(ErrorCode::UnboundVariable, node.id());
        return Value::null();
    }
    const EvalFrame& cframe = ctx.frame();
    return cframe.slot(slot);
}

ExecSignal handle_control_for_each(ExecContext& ctx, NodeView node) {
    const auto children = node.children();
    if (children.size() < 2) {
        ctx.set_error(ErrorCode::ArityMismatch, node.id());
        return ExecSignal::Error;
    }
    const uint16_t slot = node.local_slot();
    if (slot == kInvalidSlot) {
        ctx.set_error(ErrorCode::UnboundVariable, node.id());
        return ExecSignal::Error;
    }
    const Value iterable = ctx.eval_expr(children[0]);
    if (ctx.has_error()) {
        return ExecSignal::Error;
    }
    if (iterable.type_id() != kTypeList) {
        ctx.set_error(ErrorCode::TypeMismatch, node.id());
        return ExecSignal::Error;
    }
    const ValueList& list = iterable.as_list();
    if (!list) {
        return ExecSignal::Continue;
    }

    const uint32_t max_iters = ctx.limits().max_loop_iterations;
    uint32_t iterations = 0;
    for (const Value& elem : *list) {
        if (iterations >= max_iters) {
            ctx.set_error(ErrorCode::ExecLoopLimitExceeded, node.id());
            return ExecSignal::Error;
        }
        ++iterations;
        ctx.frame().slot(slot) = elem;
        const ExecSignal sig = ctx.exec_stmt(children[1]);
        if (sig == ExecSignal::Break) {
            break;
        }
        if (sig != ExecSignal::Continue) {
            return sig;
        }
    }
    return ExecSignal::Continue;
}

ExecSignal handle_control_return(ExecContext& ctx, NodeView node) {
    const auto children = node.children();
    if (!children.empty()) {
        Value v = ctx.eval_expr(children[0]);
        if (ctx.has_error()) {
            return ExecSignal::Error;
        }
        ctx.set_return_value(std::move(v));
    } else {
        ctx.set_return_value(Value::null());
    }
    return ExecSignal::Return;
}

ExecSignal handle_control_break(ExecContext& /*ctx*/, NodeView /*node*/) {
    return ExecSignal::Break;
}

ExecSignal handle_control_halt(ExecContext& /*ctx*/, NodeView /*node*/) {
    return ExecSignal::Halt;
}

ExecSignal handle_control_delay(ExecContext& ctx, NodeView node) {
    const auto children = node.children();
    if (children.empty()) {
        ctx.set_error(ErrorCode::ArityMismatch, node.id());
        return ExecSignal::Error;
    }
    const AttrEntry* delay_attr = node.find_attr_hashed(kHashDelayMs, "delay_ms");
    if (delay_attr == nullptr) {
        ctx.set_error(ErrorCode::MissingRequiredAttr, node.id());
        return ExecSignal::Error;
    }
    if (delay_attr->value.type_id() != kTypeInt64) {
        ctx.set_error(ErrorCode::TypeMismatch, node.id());
        return ExecSignal::Error;
    }
    const AsyncScheduler* sched = ctx.scheduler();
    if (sched == nullptr || !sched->valid()) {
        ctx.set_error(ErrorCode::MissingHandler, node.id());
        return ExecSignal::Error;
    }
    auto mod_sp = ctx.module_shared();
    if (!mod_sp) {
        ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
        return ExecSignal::Error;
    }
    const int64_t raw_ms = delay_attr->value.as_i64();
    const uint64_t delay_ms = raw_ms > 0 ? static_cast<uint64_t>(raw_ms) : 0ULL;
    AsyncTask task{std::move(mod_sp), children[0], ctx.frame().materialize()};
    sched->schedule(sched->user_data, delay_ms, std::move(task));
    return ExecSignal::Continue;
}

void bind_expr_if_present(ExecutionEngine& engine,
                          const Schema& schema,
                          std::string_view op_name,
                          ExprHandler fn) {
    if (auto id = schema.find_op(op_name)) {
        engine.bind_expr(*id, fn);
    }
}

void bind_stmt_if_present(ExecutionEngine& engine,
                          const Schema& schema,
                          std::string_view op_name,
                          StmtHandler fn) {
    if (auto id = schema.find_op(op_name)) {
        engine.bind_stmt(*id, fn);
    }
}

}  // namespace

void register_core_handlers(ExecutionEngine& engine, const Schema& schema) {
    // core.literal (8 ops)
    bind_expr_if_present(engine, schema, "core.literal.null", &handle_literal_null);
    bind_expr_if_present(engine, schema, "core.literal.bool", &handle_literal_value);
    bind_expr_if_present(engine, schema, "core.literal.i64", &handle_literal_value);
    bind_expr_if_present(engine, schema, "core.literal.f64", &handle_literal_value);
    bind_expr_if_present(engine, schema, "core.literal.str", &handle_literal_value);
    bind_expr_if_present(engine, schema, "core.literal.bytes", &handle_literal_value);
    bind_expr_if_present(engine, schema, "core.literal.list", &handle_literal_value);
    bind_expr_if_present(engine, schema, "core.literal.map", &handle_literal_value);

    // core.logic (4 ops)
    bind_expr_if_present(engine, schema, "core.logic.all_of", &handle_logic_all_of);
    bind_expr_if_present(engine, schema, "core.logic.any_of", &handle_logic_any_of);
    bind_expr_if_present(engine, schema, "core.logic.not", &handle_logic_not);
    bind_expr_if_present(engine, schema, "core.logic.ite", &handle_logic_ite);

    // core.cmp (9 ops)
    bind_expr_if_present(engine, schema, "core.cmp.eq", &handle_cmp_binary<CmpKind::Eq>);
    bind_expr_if_present(engine, schema, "core.cmp.neq", &handle_cmp_binary<CmpKind::Neq>);
    bind_expr_if_present(engine, schema, "core.cmp.lt", &handle_cmp_binary<CmpKind::Lt>);
    bind_expr_if_present(engine, schema, "core.cmp.lte", &handle_cmp_binary<CmpKind::Lte>);
    bind_expr_if_present(engine, schema, "core.cmp.gt", &handle_cmp_binary<CmpKind::Gt>);
    bind_expr_if_present(engine, schema, "core.cmp.gte", &handle_cmp_binary<CmpKind::Gte>);
    bind_expr_if_present(engine, schema, "core.cmp.in", &handle_cmp_in);
    bind_expr_if_present(engine, schema, "core.cmp.prefix", &handle_cmp_prefix);
    bind_expr_if_present(engine, schema, "core.cmp.between", &handle_cmp_between);

    // core.arith (5 ops)
    bind_expr_if_present(engine, schema, "core.arith.add", &handle_arith_binary<ArithKind::Add>);
    bind_expr_if_present(engine, schema, "core.arith.sub", &handle_arith_binary<ArithKind::Sub>);
    bind_expr_if_present(engine, schema, "core.arith.mul", &handle_arith_binary<ArithKind::Mul>);
    bind_expr_if_present(engine, schema, "core.arith.div", &handle_arith_binary<ArithKind::Div>);
    bind_expr_if_present(engine, schema, "core.arith.neg", &handle_arith_neg);

    // core.control (9 ops)
    bind_stmt_if_present(engine, schema, "core.control.seq", &handle_control_seq);
    bind_stmt_if_present(engine, schema, "core.control.if", &handle_control_if);
    bind_stmt_if_present(engine, schema, "core.control.let", &handle_control_let);
    bind_expr_if_present(engine, schema, "core.control.var", &handle_control_var);
    bind_stmt_if_present(engine, schema, "core.control.for_each", &handle_control_for_each);
    bind_stmt_if_present(engine, schema, "core.control.return", &handle_control_return);
    bind_stmt_if_present(engine, schema, "core.control.break", &handle_control_break);
    bind_stmt_if_present(engine, schema, "core.control.halt", &handle_control_halt);
    bind_stmt_if_present(engine, schema, "core.control.delay", &handle_control_delay);
}

}  // namespace dendron
