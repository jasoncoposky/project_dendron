#include "dendron/ast.hpp"
#include "dendron/schema.hpp"
#include "dendron/validator.hpp"
#include "test_main.hpp"

#include <memory>
#include <string>
#include <vector>

using namespace dendron;

namespace {

bool has_error(const ValidationResult& res, ErrorCode code) {
    for (const Diagnostic& d : res.diagnostics) {
        if (d.severity == Severity::Error && d.code == code) {
            return true;
        }
    }
    return false;
}

const Diagnostic* find_diag(const ValidationResult& res, ErrorCode code) {
    for (const Diagnostic& d : res.diagnostics) {
        if (d.code == code) {
            return &d;
        }
    }
    return nullptr;
}

TypeId infer_literal_type(NodeView node, std::span<const TypeId>, DiagnosticSink&) {
    const AttrEntry* val = node.find_attr("value");
    if (val == nullptr) {
        return kTypeAny;
    }
    return val->value.type_id();
}

TypeId infer_add_type(NodeView node, std::span<const TypeId> child_types, DiagnosticSink& diags) {
    if (child_types.size() != 2) {
        return kTypeAny;
    }
    if (child_types[0] == kTypeFloat64 || child_types[1] == kTypeFloat64) {
        if ((child_types[0] == kTypeInt64 || child_types[0] == kTypeFloat64 ||
             child_types[0] == kTypeAny) &&
            (child_types[1] == kTypeInt64 || child_types[1] == kTypeFloat64 ||
             child_types[1] == kTypeAny)) {
            return kTypeFloat64;
        }
    }
    if ((child_types[0] == kTypeInt64 || child_types[0] == kTypeAny) &&
        (child_types[1] == kTypeInt64 || child_types[1] == kTypeAny)) {
        return kTypeInt64;
    }

    SourceSpan span{};
    if (const SourceSpan* s = node.span(); s != nullptr) {
        span = *s;
    }
    diags.push_back(Diagnostic{
        Severity::Error,
        ErrorCode::TypeMismatch,
        "add requires numeric operands",
        node.id(),
        span,
    });
    return kTypeAny;
}

void validate_non_empty_name(NodeView node, DiagnosticSink& diags) {
    const AttrEntry* attr = node.find_attr("name");
    if (attr != nullptr && attr->value.type_id() == kTypeString &&
        attr->value.as_string_view().empty()) {
        SourceSpan span{};
        if (const SourceSpan* s = node.span(); s != nullptr) {
            span = *s;
        }
        diags.push_back(Diagnostic{
            Severity::Error,
            ErrorCode::DomainValidationFailed,
            "name must not be empty",
            node.id(),
            span,
        });
    }
}

void validate_warn_only(NodeView node, DiagnosticSink& diags) {
    SourceSpan span{};
    if (const SourceSpan* s = node.span(); s != nullptr) {
        span = *s;
    }
    diags.push_back(Diagnostic{
        Severity::Warning,
        ErrorCode::Ok,
        "deprecated op",
        node.id(),
        span,
    });
}

struct TestSchema {
    std::shared_ptr<const Schema> schema;
    OpId lit = kInvalidOp;
    OpId dyn_expr = kInvalidOp;
    OpId add = kInvalidOp;
    OpId not_op = kInvalidOp;
    OpId if_stmt = kInvalidOp;
    OpId block = kInvalidOp;
    OpId named_stmt = kInvalidOp;
    OpId warn_stmt = kInvalidOp;
    OpId mode_expr = kInvalidOp;
    OpId sum_expr = kInvalidOp;
};

TestSchema make_test_schema() {
    SchemaRegistry reg;
    auto d = reg.dialect("test", 1);

    d.op("test.lit", NodeCategory::Expr)
        .attr("value", kTypeAny, /*required=*/true)
        .returns(kTypeAny)
        .type_infer(&infer_literal_type);

    d.op("test.dyn", NodeCategory::Expr).returns(kTypeAny);

    d.op("test.add", NodeCategory::Expr)
        .child("lhs", NodeCategory::Expr, kTypeAny)
        .child("rhs", NodeCategory::Expr, kTypeAny)
        .returns(kTypeInt64)
        .type_infer(&infer_add_type);

    d.op("test.not", NodeCategory::Expr)
        .child("operand", NodeCategory::Expr, kTypeBool)
        .returns(kTypeBool);

    d.op("test.if", NodeCategory::Stmt)
        .child("cond", NodeCategory::Expr, kTypeBool)
        .child("then", NodeCategory::Stmt, kTypeStmt)
        .child("else", NodeCategory::Stmt, kTypeStmt, /*optional=*/true)
        .returns(kTypeStmt);

    d.op("test.block", NodeCategory::Stmt)
        .variadic_children(1, 3, NodeCategory::Stmt, kTypeStmt)
        .returns(kTypeStmt);

    d.op("test.named", NodeCategory::Stmt)
        .attr("name", kTypeString, /*required=*/true)
        .attr("note", kTypeString, /*required=*/false)
        .returns(kTypeStmt)
        .validator(&validate_non_empty_name);

    d.op("test.warn", NodeCategory::Stmt).returns(kTypeStmt).validator(&validate_warn_only);

    d.op("test.mode", NodeCategory::Expr)
        .attr("mode",
              kTypeString,
              /*required=*/true,
              std::nullopt,
              {Value::from_string("fast"), Value::from_string("safe")})
        .returns(kTypeString);

    d.op("test.sum", NodeCategory::Expr)
        .variadic_children(1, 8, NodeCategory::Expr, kTypeInt64)
        .returns(kTypeInt64);

    auto frozen = reg.freeze();
    TestSchema ts;
    ts.schema = frozen.value();
    ts.lit = *ts.schema->find_op("test.lit");
    ts.dyn_expr = *ts.schema->find_op("test.dyn");
    ts.add = *ts.schema->find_op("test.add");
    ts.not_op = *ts.schema->find_op("test.not");
    ts.if_stmt = *ts.schema->find_op("test.if");
    ts.block = *ts.schema->find_op("test.block");
    ts.named_stmt = *ts.schema->find_op("test.named");
    ts.warn_stmt = *ts.schema->find_op("test.warn");
    ts.mode_expr = *ts.schema->find_op("test.mode");
    ts.sum_expr = *ts.schema->find_op("test.sum");
    return ts;
}

}  // namespace

TEST(IsTypeCompatible) {
    ASSERT_TRUE(Validator::is_type_compatible(kTypeInt64, kTypeInt64));
    ASSERT_TRUE(Validator::is_type_compatible(kTypeAny, kTypeBool));
    ASSERT_TRUE(Validator::is_type_compatible(kTypeInt64, kTypeAny));
    ASSERT_TRUE(Validator::is_type_compatible(kTypeAny, kTypeAny));
    ASSERT_FALSE(Validator::is_type_compatible(kTypeInt64, kTypeBool));
    ASSERT_FALSE(Validator::is_type_compatible(kTypeString, kTypeFloat64));
}

TEST(ValidTreePopulatesTypesAndFingerprint) {
    auto ts = make_test_schema();

    AstBuilder b;
    NodeId lit_bool =
        b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_bool(true)).build();
    NodeId cond = b.node(ts.not_op, NodeCategory::Expr).child(lit_bool).build();
    NodeId then_stmt =
        b.node(ts.named_stmt, NodeCategory::Stmt).attr("name", Value::from_string("ok")).build();
    NodeId if_node = b.node(ts.if_stmt, NodeCategory::Stmt).child(cond).child(then_stmt).build();
    NodeId root = b.node(ts.block, NodeCategory::Stmt).child(if_node).build();
    b.add_root(root);

    AstModule mod = b.build_mutable();
    ASSERT_EQ(mod.schema_fingerprint, 0u);

    ValidationResult res = Validator::validate(mod, *ts.schema);
    ASSERT_TRUE(res.ok());
    ASSERT_EQ(res.diagnostics.size(), 0u);
    ASSERT_EQ(mod.nodes[lit_bool].resolved_type, kTypeBool);
    ASSERT_EQ(mod.nodes[cond].resolved_type, kTypeBool);
    ASSERT_EQ(mod.nodes[then_stmt].resolved_type, kTypeStmt);
    ASSERT_EQ(mod.nodes[if_node].resolved_type, kTypeStmt);
    ASSERT_EQ(mod.nodes[root].resolved_type, kTypeStmt);
    ASSERT_EQ(mod.schema_fingerprint, ts.schema->fingerprint());
}

TEST(Tier1_UnknownOp) {
    auto ts = make_test_schema();
    AstBuilder b;
    SourceSpan sp{10, 4, "test.den"};
    NodeId bad = b.node(999, NodeCategory::Expr).span(sp).build();
    b.add_root(bad);

    AstModule mod = b.build_mutable();
    ValidationResult res = Validator::validate(mod, *ts.schema);
    ASSERT_FALSE(res.ok());
    const Diagnostic* diag = find_diag(res, ErrorCode::UnknownOp);
    ASSERT_TRUE(diag != nullptr);
    ASSERT_EQ(diag->node_id, bad);
    ASSERT_EQ(diag->span, sp);
    ASSERT_EQ(mod.schema_fingerprint, 0u);
}

TEST(Tier1_InvalidNodeId_RootAndChild) {
    auto ts = make_test_schema();

    // Invalid root
    {
        AstBuilder b;
        b.add_root(42);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::InvalidNodeId));
    }

    // Invalid child
    {
        AstBuilder b;
        SourceSpan sp{5, 2, "bad_child.den"};
        NodeId root = b.node(ts.not_op, NodeCategory::Expr).child(1234).span(sp).build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        const Diagnostic* diag = find_diag(res, ErrorCode::InvalidNodeId);
        ASSERT_TRUE(diag != nullptr);
        ASSERT_EQ(diag->node_id, root);
        ASSERT_EQ(diag->span, sp);
    }
}

TEST(Tier1_CycleDetected) {
    auto ts = make_test_schema();

    AstBuilder b;
    NodeId n0 = b.node(ts.not_op, NodeCategory::Expr).child(1).build();
    NodeId n1 = b.node(ts.not_op, NodeCategory::Expr).child(0).build();
    b.add_root(n0);
    (void)n1;

    AstModule mod = b.build_mutable();
    ValidationResult res = Validator::validate(mod, *ts.schema);
    ASSERT_FALSE(res.ok());
    ASSERT_TRUE(has_error(res, ErrorCode::CycleDetected));
    ASSERT_EQ(mod.schema_fingerprint, 0u);
}

TEST(Tier1_DepthLimitExceeded) {
    auto ts = make_test_schema();

    // Depth 4 chain: n3 -> n2 -> n1 -> n0
    AstBuilder b;
    NodeId n0 = b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_bool(true)).build();
    NodeId n1 = b.node(ts.not_op, NodeCategory::Expr).child(n0).build();
    NodeId n2 = b.node(ts.not_op, NodeCategory::Expr).child(n1).build();
    NodeId n3 = b.node(ts.not_op, NodeCategory::Expr).child(n2).build();
    b.add_root(n3);

    AstModule mod = b.build_mutable();

    // Exact limit 4 should pass
    ValidationLimits lim_ok;
    lim_ok.max_depth = 4;
    ValidationResult res_ok = Validator::validate(mod, *ts.schema, lim_ok);
    ASSERT_TRUE(res_ok.ok());

    // Limit 3 should fail with DepthLimitExceeded
    ValidationLimits lim_fail;
    lim_fail.max_depth = 3;
    ValidationResult res_fail = Validator::validate(mod, *ts.schema, lim_fail);
    ASSERT_FALSE(res_fail.ok());
    ASSERT_TRUE(has_error(res_fail, ErrorCode::DepthLimitExceeded));
}

TEST(Tier1_NodeLimitExceeded) {
    auto ts = make_test_schema();

    AstBuilder b;
    NodeId n0 = b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
    NodeId n1 = b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
    NodeId n2 = b.node(ts.add, NodeCategory::Expr).child(n0).child(n1).build();
    b.add_root(n2);

    AstModule mod = b.build_mutable();
    ValidationLimits lim;
    lim.max_nodes = 2;
    ValidationResult res = Validator::validate(mod, *ts.schema, lim);
    ASSERT_FALSE(res.ok());
    ASSERT_TRUE(has_error(res, ErrorCode::NodeLimitExceeded));
}

TEST(Tier1_ArityMismatch_FixedAndVariadic) {
    auto ts = make_test_schema();

    // Fixed: too few required children (if requires 2..3, given 1)
    {
        AstBuilder b;
        NodeId c = b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_bool(true)).build();
        NodeId root = b.node(ts.if_stmt, NodeCategory::Stmt).child(c).build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::ArityMismatch));
    }

    // Fixed: too many children (not_op expects 1, given 2)
    {
        AstBuilder b;
        NodeId c0 = b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_bool(true)).build();
        NodeId c1 = b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_bool(false)).build();
        NodeId root = b.node(ts.not_op, NodeCategory::Expr).child(c0).child(c1).build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::ArityMismatch));
    }

    // Variadic: below min_count (block expects 1..3, given 0)
    {
        AstBuilder b;
        NodeId root = b.node(ts.block, NodeCategory::Stmt).build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::ArityMismatch));
    }

    // Variadic: above max_count (block expects 1..3, given 4)
    {
        AstBuilder b;
        NodeId s0 = b.node(ts.named_stmt, NodeCategory::Stmt).attr("name", Value::from_string("a")).build();
        NodeId s1 = b.node(ts.named_stmt, NodeCategory::Stmt).attr("name", Value::from_string("b")).build();
        NodeId s2 = b.node(ts.named_stmt, NodeCategory::Stmt).attr("name", Value::from_string("c")).build();
        NodeId s3 = b.node(ts.named_stmt, NodeCategory::Stmt).attr("name", Value::from_string("d")).build();
        NodeId root = b.node(ts.block, NodeCategory::Stmt)
                          .child(s0)
                          .child(s1)
                          .child(s2)
                          .child(s3)
                          .build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::ArityMismatch));
    }
}

TEST(Tier1_CategoryMismatch_NodeAndChild) {
    auto ts = make_test_schema();

    // Node itself has wrong category (test.lit is Expr, marked as Stmt)
    {
        AstBuilder b;
        NodeId n = b.node(ts.lit, NodeCategory::Stmt).attr("value", Value::from_i64(1)).build();
        b.add_root(n);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::CategoryMismatch));
    }

    // Fixed child has wrong category (if cond expects Expr, given Stmt)
    {
        AstBuilder b;
        NodeId s0 = b.node(ts.named_stmt, NodeCategory::Stmt).attr("name", Value::from_string("a")).build();
        NodeId s1 = b.node(ts.named_stmt, NodeCategory::Stmt).attr("name", Value::from_string("b")).build();
        NodeId root = b.node(ts.if_stmt, NodeCategory::Stmt).child(s0).child(s1).build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::CategoryMismatch));
    }

    // Variadic child has wrong category (block expects Stmt, given Expr)
    {
        AstBuilder b;
        NodeId e = b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId root = b.node(ts.block, NodeCategory::Stmt).child(e).build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::CategoryMismatch));
    }
}

TEST(Tier1_Attributes_RequiredUnknownDuplicateTypeEnumUi) {
    auto ts = make_test_schema();

    // Missing required attribute
    {
        AstBuilder b;
        NodeId root = b.node(ts.named_stmt, NodeCategory::Stmt).build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::MissingRequiredAttr));
    }

    // Unknown attribute rejected by default, allowed with allow_unknown_attrs = true
    {
        AstBuilder b;
        NodeId root = b.node(ts.named_stmt, NodeCategory::Stmt)
                          .attr("name", Value::from_string("ok"))
                          .attr("extra", Value::from_i64(7))
                          .build();
        b.add_root(root);
        AstModule mod = b.build_mutable();

        ValidationResult res_strict = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res_strict.ok());
        ASSERT_TRUE(has_error(res_strict, ErrorCode::UnknownAttr));

        ValidationLimits lim;
        lim.allow_unknown_attrs = true;
        ValidationResult res_relaxed = Validator::validate(mod, *ts.schema, lim);
        ASSERT_TRUE(res_relaxed.ok());
    }

    // Duplicate attribute key
    {
        AstBuilder b;
        NodeId root = b.node(ts.named_stmt, NodeCategory::Stmt)
                          .attr("name", Value::from_string("a"))
                          .attr("name", Value::from_string("b"))
                          .build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::DuplicateDefinition));
    }

    // Attribute type mismatch (and optional null allowed)
    {
        AstBuilder b;
        NodeId root = b.node(ts.named_stmt, NodeCategory::Stmt)
                          .attr("name", Value::from_i64(123))
                          .build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::AttrTypeMismatch));
    }
    {
        AstBuilder b;
        NodeId root = b.node(ts.named_stmt, NodeCategory::Stmt)
                          .attr("name", Value::from_string("ok"))
                          .attr("note", Value::null())
                          .build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_TRUE(res.ok());
    }

    // EnumConstraintViolation
    {
        AstBuilder b;
        NodeId root = b.node(ts.mode_expr, NodeCategory::Expr)
                          .attr("mode", Value::from_string("turbo"))
                          .build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::EnumConstraintViolation));
    }
    {
        AstBuilder b;
        NodeId root = b.node(ts.mode_expr, NodeCategory::Expr)
                          .attr("mode", Value::from_string("fast"))
                          .build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_TRUE(res.ok());
    }

    // Reserved "ui" attribute: Map accepted, non-Map rejected
    {
        AstBuilder b;
        Value ui_map = Value::from_map({{"x", Value::from_i64(10)}, {"y", Value::from_i64(20)}});
        NodeId root = b.node(ts.named_stmt, NodeCategory::Stmt)
                          .attr("name", Value::from_string("ok"))
                          .attr("ui", ui_map)
                          .build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_TRUE(res.ok());
    }
    {
        AstBuilder b;
        NodeId root = b.node(ts.named_stmt, NodeCategory::Stmt)
                          .attr("name", Value::from_string("ok"))
                          .attr("ui", Value::from_string("not-a-map"))
                          .build();
        b.add_root(root);
        AstModule mod = b.build_mutable();
        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::AttrTypeMismatch));
    }
}

TEST(Tier2_StaticAndGradualTyping) {
    auto ts = make_test_schema();

    // Int64 passed to Bool slot fails with TypeMismatch
    {
        AstBuilder b;
        SourceSpan sp{20, 8, "type.den"};
        NodeId num =
            b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_i64(42)).span(sp).build();
        NodeId root = b.node(ts.not_op, NodeCategory::Expr).child(num).build();
        b.add_root(root);
        AstModule mod = b.build_mutable();

        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        const Diagnostic* diag = find_diag(res, ErrorCode::TypeMismatch);
        ASSERT_TRUE(diag != nullptr);
        ASSERT_EQ(diag->node_id, num);
        ASSERT_EQ(diag->span, sp);
        ASSERT_EQ(mod.schema_fingerprint, 0u);
    }

    // kTypeAny passed to Bool slot succeeds (gradual typing)
    {
        AstBuilder b;
        NodeId dyn = b.node(ts.dyn_expr, NodeCategory::Expr).build();
        NodeId root = b.node(ts.not_op, NodeCategory::Expr).child(dyn).build();
        b.add_root(root);
        AstModule mod = b.build_mutable();

        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_TRUE(res.ok());
        ASSERT_EQ(mod.nodes[dyn].resolved_type, kTypeAny);
        ASSERT_EQ(mod.nodes[root].resolved_type, kTypeBool);
    }

    // Custom TypeInferFn propagates Float64 and can emit errors on invalid types
    {
        AstBuilder b;
        NodeId i = b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId f = b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_f64(2.5)).build();
        NodeId sum = b.node(ts.add, NodeCategory::Expr).child(i).child(f).build();
        b.add_root(sum);
        AstModule mod = b.build_mutable();

        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_TRUE(res.ok());
        ASSERT_EQ(mod.nodes[sum].resolved_type, kTypeFloat64);
    }
    {
        AstBuilder b;
        SourceSpan sp{30, 1, "add.den"};
        NodeId s =
            b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_string("hi")).build();
        NodeId i = b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId sum = b.node(ts.add, NodeCategory::Expr).child(s).child(i).span(sp).build();
        b.add_root(sum);
        AstModule mod = b.build_mutable();

        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        const Diagnostic* diag = find_diag(res, ErrorCode::TypeMismatch);
        ASSERT_TRUE(diag != nullptr);
        ASSERT_EQ(diag->node_id, sum);
        ASSERT_EQ(diag->span, sp);
    }
}

TEST(Tier3_DomainValidatorsAndWarnings) {
    auto ts = make_test_schema();

    // Custom ValidateFn emitting DomainValidationFailed -> ok() == false
    {
        AstBuilder b;
        SourceSpan sp{40, 3, "domain.den"};
        NodeId root = b.node(ts.named_stmt, NodeCategory::Stmt)
                          .attr("name", Value::from_string(""))
                          .span(sp)
                          .build();
        b.add_root(root);
        AstModule mod = b.build_mutable();

        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        const Diagnostic* diag = find_diag(res, ErrorCode::DomainValidationFailed);
        ASSERT_TRUE(diag != nullptr);
        ASSERT_EQ(diag->node_id, root);
        ASSERT_EQ(diag->span, sp);
        ASSERT_EQ(mod.schema_fingerprint, 0u);
    }

    // Warning-only diagnostic -> ok() == true and fingerprint set
    {
        AstBuilder b;
        SourceSpan sp{50, 1, "warn.den"};
        NodeId root = b.node(ts.warn_stmt, NodeCategory::Stmt).span(sp).build();
        b.add_root(root);
        AstModule mod = b.build_mutable();

        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_TRUE(res.ok());
        ASSERT_EQ(res.diagnostics.size(), 1u);
        ASSERT_EQ(res.diagnostics[0].severity, Severity::Warning);
        ASSERT_EQ(res.diagnostics[0].node_id, root);
        ASSERT_EQ(res.diagnostics[0].span, sp);
        ASSERT_EQ(mod.schema_fingerprint, ts.schema->fingerprint());
    }
}

TEST(EdgeCase_SharedDagValidAndDepthViolation) {
    auto ts = make_test_schema();

    // Shared subtree: shared_top -> leaf (height = 2)
    // Root `add`:
    //   lhs = shared_top (depth 2 -> leaf at depth 3; marks shared_top Black with height 2)
    //   rhs = add(lit, shared_top) (rhs at depth 2, so shared_top via rhs reaches depth 4!)
    AstBuilder b;
    NodeId leaf = b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
    NodeId shared_top = b.node(ts.sum_expr, NodeCategory::Expr).child(leaf).build();
    NodeId other = b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
    NodeId deeper = b.node(ts.add, NodeCategory::Expr).child(other).child(shared_top).build();
    NodeId root = b.node(ts.add, NodeCategory::Expr).child(shared_top).child(deeper).build();
    b.add_root(root);

    AstModule mod = b.build_mutable();

    // Valid reuse when max_depth >= 4
    ValidationLimits lim_ok;
    lim_ok.max_depth = 4;
    ValidationResult res_ok = Validator::validate(mod, *ts.schema, lim_ok);
    ASSERT_TRUE(res_ok.ok());
    ASSERT_EQ(mod.nodes[root].resolved_type, kTypeInt64);

    // Depth violation via deeper path to already-Black shared_top when max_depth == 3
    ValidationLimits lim_fail;
    lim_fail.max_depth = 3;
    ValidationResult res_fail = Validator::validate(mod, *ts.schema, lim_fail);
    ASSERT_FALSE(res_fail.ok());
    ASSERT_TRUE(has_error(res_fail, ErrorCode::DepthLimitExceeded));
}

TEST(EdgeCase_SelfLoopCycle) {
    auto ts = make_test_schema();

    AstBuilder b;
    NodeId n0 = b.node(ts.not_op, NodeCategory::Expr).child(0).build();
    b.add_root(n0);

    AstModule mod = b.build_mutable();
    ValidationResult res = Validator::validate(mod, *ts.schema);
    ASSERT_FALSE(res.ok());
    ASSERT_TRUE(has_error(res, ErrorCode::CycleDetected));
}

TEST(EdgeCase_RevalidationFailureClearsStaleFingerprint) {
    auto ts = make_test_schema();

    AstBuilder b;
    NodeId lit = b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_i64(5)).build();
    b.add_root(lit);

    AstModule mod = b.build_mutable();
    ValidationResult res1 = Validator::validate(mod, *ts.schema);
    ASSERT_TRUE(res1.ok());
    ASSERT_EQ(mod.schema_fingerprint, ts.schema->fingerprint());
    ASSERT_NE(mod.schema_fingerprint, 0u);

    // Corrupt module and re-validate (node limit failure)
    ValidationLimits tiny;
    tiny.max_nodes = 0;
    ValidationResult res2 = Validator::validate(mod, *ts.schema, tiny);
    ASSERT_FALSE(res2.ok());
    ASSERT_EQ(mod.schema_fingerprint, 0u);
}

TEST(EdgeCase_CorruptChildAndAttrSlices) {
    auto ts = make_test_schema();

    // Out-of-bounds child_offset / child_count
    {
        AstModule mod;
        Node n;
        n.op = ts.not_op;
        n.category = NodeCategory::Expr;
        n.child_offset = 10;
        n.child_count = 1;
        mod.nodes.push_back(n);
        mod.roots.push_back(0);

        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::InvalidNodeId));
    }

    // Out-of-bounds attr_offset / attr_count
    {
        AstModule mod;
        Node n;
        n.op = ts.dyn_expr;
        n.category = NodeCategory::Expr;
        n.attr_offset = 5;
        n.attr_count = 2;
        mod.nodes.push_back(n);
        mod.roots.push_back(0);

        ValidationResult res = Validator::validate(mod, *ts.schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res, ErrorCode::InvalidNodeId));
    }
}

TEST(EdgeCase_VariadicChildTypeMismatch) {
    auto ts = make_test_schema();

    AstBuilder b;
    SourceSpan sp{60, 5, "variadic_type.den"};
    NodeId good = b.node(ts.lit, NodeCategory::Expr).attr("value", Value::from_i64(10)).build();
    NodeId bad = b.node(ts.lit, NodeCategory::Expr)
                     .attr("value", Value::from_string("oops"))
                     .span(sp)
                     .build();
    NodeId root = b.node(ts.sum_expr, NodeCategory::Expr).child(good).child(bad).build();
    b.add_root(root);

    AstModule mod = b.build_mutable();
    ValidationResult res = Validator::validate(mod, *ts.schema);
    ASSERT_FALSE(res.ok());
    const Diagnostic* diag = find_diag(res, ErrorCode::TypeMismatch);
    ASSERT_TRUE(diag != nullptr);
    ASSERT_EQ(diag->node_id, bad);
    ASSERT_EQ(diag->span, sp);
}
