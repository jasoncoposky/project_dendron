#include "dendron/dialects.hpp"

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

}  // namespace dendron
