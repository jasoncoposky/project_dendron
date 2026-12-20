#include "dendron/smt_z3.hpp"
#include "dendron/dialects.hpp"
#include "test_main.hpp"

#include <memory>
#include <string>

using namespace dendron;
using namespace dendron::smt;

namespace {

std::shared_ptr<const Schema> make_test_schema() {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto d = reg.dialect("test.sym", 1);
    d.op("test.sym.i64", NodeCategory::Expr)
        .attr("name", kTypeString, true)
        .returns(kTypeInt64);
    d.op("test.sym.str", NodeCategory::Expr)
        .attr("name", kTypeString, true)
        .returns(kTypeString);
    d.op("test.sym.bool", NodeCategory::Expr)
        .attr("name", kTypeString, true)
        .returns(kTypeBool);
    auto res = reg.freeze();
    return res.ok() ? std::move(res).value() : nullptr;
}

void attach_test_sym_lowerer(Z3LoweringContext& ctx, const Schema& schema) {
    const OpId op_i64 = *schema.find_op("test.sym.i64");
    const OpId op_str = *schema.find_op("test.sym.str");
    const OpId op_bool = *schema.find_op("test.sym.bool");
    ctx.set_dialect_lowerer([op_i64, op_str, op_bool](Z3LoweringContext& lctx, NodeView node)
                                -> std::optional<LowerResult> {
        const AttrEntry* n = node.find_attr("name");
        if (!n || n->value.type_id() != kTypeString) {
            return std::nullopt;
        }
        const std::string_view vname = n->value.as_string_view();
        if (node.op() == op_i64) return LowerResult::success(lctx.int_var(vname));
        if (node.op() == op_str) return LowerResult::success(lctx.string_var(vname));
        if (node.op() == op_bool) return LowerResult::success(lctx.bool_var(vname));
        return std::nullopt;
    });
}

}  // namespace

TEST(arithmetic_and_logic_unsat_proof) {
    auto schema = make_test_schema();
    ASSERT_TRUE(schema != nullptr);

    AstBuilder b;
    const NodeId x = b.node(*schema->find_op("test.sym.i64"), NodeCategory::Expr)
                         .attr("name", Value::from_string("x"))
                         .build();
    const NodeId ten = b.node(*schema->find_op("core.literal.i64"), NodeCategory::Expr)
                           .attr("value", Value::from_i64(10))
                           .build();
    const NodeId five = b.node(*schema->find_op("core.literal.i64"), NodeCategory::Expr)
                            .attr("value", Value::from_i64(5))
                            .build();
    const NodeId x_plus_5 = b.node(*schema->find_op("core.arith.add"), NodeCategory::Expr)
                                .child(x)
                                .child(five)
                                .build();
    const NodeId gt_10 = b.node(*schema->find_op("core.cmp.gt"), NodeCategory::Expr)
                             .child(x)
                             .child(ten)
                             .build();
    const NodeId sum_le_15 = b.node(*schema->find_op("core.cmp.lte"), NodeCategory::Expr)
                                 .child(x_plus_5)
                                 .child(b.node(*schema->find_op("core.literal.i64"), NodeCategory::Expr)
                                            .attr("value", Value::from_i64(15))
                                            .build())
                                 .build();
    const NodeId both = b.node(*schema->find_op("core.logic.all_of"), NodeCategory::Expr)
                            .child(gt_10)
                            .child(sum_le_15)
                            .build();
    b.add_root(both);
    auto mod = b.finish();

    z3::context zctx;
    Z3LoweringContext lctx(zctx, *schema);
    attach_test_sym_lowerer(lctx, *schema);

    auto res = lctx.lower_expr(*mod, both);
    ASSERT_TRUE(res.ok());

    z3::solver s(zctx);
    s.add(*res.expr);
    ASSERT_EQ(s.check(), z3::unsat);
}

TEST(string_prefix_and_in_set_counterexample) {
    auto schema = make_test_schema();
    ASSERT_TRUE(schema != nullptr);

    AstBuilder b;
    const NodeId path = b.node(*schema->find_op("test.sym.str"), NodeCategory::Expr)
                            .attr("name", Value::from_string("path"))
                            .build();
    const NodeId role = b.node(*schema->find_op("test.sym.str"), NodeCategory::Expr)
                            .attr("name", Value::from_string("role"))
                            .build();
    const NodeId pref = b.node(*schema->find_op("core.cmp.prefix"), NodeCategory::Expr)
                            .child(path)
                            .child(b.node(*schema->find_op("core.literal.str"), NodeCategory::Expr)
                                       .attr("value", Value::from_string("/clinical/"))
                                       .build())
                            .build();
    ValueListEntries roles;
    roles.push_back(Value::from_string("auditor"));
    roles.push_back(Value::from_string("physician"));
    const NodeId role_in = b.node(*schema->find_op("core.cmp.in"), NodeCategory::Expr)
                               .child(role)
                               .attr("set", Value::from_list(std::move(roles)))
                               .build();
    const NodeId expr = b.node(*schema->find_op("core.logic.all_of"), NodeCategory::Expr)
                            .child(pref)
                            .child(role_in)
                            .build();
    b.add_root(expr);
    auto mod = b.finish();

    z3::context zctx;
    Z3LoweringContext lctx(zctx, *schema);
    attach_test_sym_lowerer(lctx, *schema);

    auto res = lctx.lower_expr(*mod, expr);
    ASSERT_TRUE(res.ok());

    z3::solver s(zctx);
    s.add(*res.expr);
    ASSERT_EQ(s.check(), z3::sat);

    auto model_map = lctx.extract_model(s.get_model());
    ASSERT_TRUE(model_map.count("path") == 1);
    ASSERT_TRUE(model_map.count("role") == 1);
    ASSERT_TRUE(model_map["path"].starts_with("/clinical/"));
    ASSERT_TRUE(model_map["role"] == "auditor" || model_map["role"] == "physician");
}

TEST(between_and_locals_lowering) {
    auto schema = make_test_schema();
    ASSERT_TRUE(schema != nullptr);

    AstBuilder b;
    const NodeId v = b.node(*schema->find_op("core.control.var"), NodeCategory::Expr)
                         .attr("name", Value::from_string("assurance"))
                         .build();
    const NodeId lo = b.node(*schema->find_op("core.literal.i64"), NodeCategory::Expr)
                          .attr("value", Value::from_i64(2))
                          .build();
    const NodeId hi = b.node(*schema->find_op("core.literal.i64"), NodeCategory::Expr)
                          .attr("value", Value::from_i64(3))
                          .build();
    const NodeId btw = b.node(*schema->find_op("core.cmp.between"), NodeCategory::Expr)
                           .child(v)
                           .child(lo)
                           .child(hi)
                           .build();
    b.add_root(btw);
    auto mod = b.finish();

    z3::context zctx;
    Z3LoweringContext lctx(zctx, *schema);
    z3::expr sym_a = lctx.int_var("session.assurance");
    lctx.bind_local("assurance", sym_a);

    auto res = lctx.lower_expr(*mod, btw);
    ASSERT_TRUE(res.ok());

    z3::solver s(zctx);
    s.add(*res.expr);
    s.add(sym_a < 2);
    ASSERT_EQ(s.check(), z3::unsat);
}

TEST(glob_regex_exact_matching) {
    z3::context zctx;
    z3::expr s_var = zctx.string_const("path");

    // /clinical/*.dcm must match /clinical/scan01.dcm and NOT /public/scan01.dcm
    z3::expr match_re = glob_to_z3_in_re(zctx, s_var, "/clinical/*.dcm");
    {
        z3::solver s(zctx);
        s.add(s_var == zctx.string_val("/clinical/scan01.dcm"));
        s.add(match_re);
        ASSERT_EQ(s.check(), z3::sat);
    }
    {
        z3::solver s(zctx);
        s.add(s_var == zctx.string_val("/public/scan01.dcm"));
        s.add(match_re);
        ASSERT_EQ(s.check(), z3::unsat);
    }
    // Single-character '?' wildcard: "a?c" matches "abc" but not "ac" or "abbc"
    z3::expr q_re = glob_to_z3_in_re(zctx, s_var, "a?c");
    {
        z3::solver s(zctx);
        s.add(s_var == zctx.string_val("abc"));
        s.add(q_re);
        ASSERT_EQ(s.check(), z3::sat);
    }
    {
        z3::solver s(zctx);
        s.add(s_var == zctx.string_val("ac"));
        s.add(q_re);
        ASSERT_EQ(s.check(), z3::unsat);
    }
    {
        z3::solver s(zctx);
        s.add(s_var == zctx.string_val("abbc"));
        s.add(q_re);
        ASSERT_EQ(s.check(), z3::unsat);
    }
}

TEST(csv_contains_regex_exact_matching) {
    z3::context zctx;
    z3::expr csv = zctx.string_const("groups");
    z3::expr has_admin = csv_contains_to_z3_in_re(zctx, csv, "admin");

    {
        z3::solver s(zctx);
        s.add(csv == zctx.string_val("user, admin , ops"));
        s.add(has_admin);
        ASSERT_EQ(s.check(), z3::sat);
    }
    {
        z3::solver s(zctx);
        s.add(csv == zctx.string_val("admin"));
        s.add(has_admin);
        ASSERT_EQ(s.check(), z3::sat);
    }
    {
        // Must NOT match substring "superadmin" or "administrator"
        z3::solver s(zctx);
        s.add(csv == zctx.string_val("superadmin,administrator"));
        s.add(has_admin);
        ASSERT_EQ(s.check(), z3::unsat);
    }
    {
        // Empty needle or comma-containing needle never matches
        z3::solver s(zctx);
        s.add(csv == zctx.string_val("a,b"));
        s.add(csv_contains_to_z3_in_re(zctx, csv, ""));
        ASSERT_EQ(s.check(), z3::unsat);
    }
    {
        z3::solver s(zctx);
        s.add(csv == zctx.string_val("a,b"));
        s.add(csv_contains_to_z3_in_re(zctx, csv, "a,b"));
        ASSERT_EQ(s.check(), z3::unsat);
    }
}

TEST(demorgan_logic_and_mixed_numeric_proofs) {
    auto schema = make_test_schema();
    ASSERT_TRUE(schema != nullptr);

    AstBuilder b;
    const NodeId a = b.node(*schema->find_op("test.sym.bool"), NodeCategory::Expr)
                         .attr("name", Value::from_string("a"))
                         .build();
    const NodeId c = b.node(*schema->find_op("test.sym.bool"), NodeCategory::Expr)
                         .attr("name", Value::from_string("c"))
                         .build();
    // !(a || c) == (!a && !c)
    const NodeId lhs = b.node(*schema->find_op("core.logic.not"), NodeCategory::Expr)
                           .child(b.node(*schema->find_op("core.logic.any_of"), NodeCategory::Expr)
                                      .child(a)
                                      .child(c)
                                      .build())
                           .build();
    const NodeId rhs = b.node(*schema->find_op("core.logic.all_of"), NodeCategory::Expr)
                           .child(b.node(*schema->find_op("core.logic.not"), NodeCategory::Expr)
                                      .child(a)
                                      .build())
                           .child(b.node(*schema->find_op("core.logic.not"), NodeCategory::Expr)
                                      .child(c)
                                      .build())
                           .build();
    const NodeId neq = b.node(*schema->find_op("core.cmp.neq"), NodeCategory::Expr)
                           .child(lhs)
                           .child(rhs)
                           .build();
    b.add_root(neq);

    // Mixed int/float: -(x - 1) > 2.5 when x == -2 => -(-3) = 3 > 2.5 (SAT)
    const NodeId x = b.node(*schema->find_op("test.sym.i64"), NodeCategory::Expr)
                         .attr("name", Value::from_string("x"))
                         .build();
    const NodeId neg_diff = b.node(*schema->find_op("core.arith.neg"), NodeCategory::Expr)
                                .child(b.node(*schema->find_op("core.arith.sub"), NodeCategory::Expr)
                                           .child(x)
                                           .child(b.node(*schema->find_op("core.literal.i64"), NodeCategory::Expr)
                                                      .attr("value", Value::from_i64(1))
                                                      .build())
                                           .build())
                                .build();
    const NodeId gt_25 = b.node(*schema->find_op("core.cmp.gt"), NodeCategory::Expr)
                             .child(neg_diff)
                             .child(b.node(*schema->find_op("core.literal.f64"), NodeCategory::Expr)
                                        .attr("value", Value::from_f64(2.5))
                                        .build())
                             .build();
    b.add_root(gt_25);

    auto mod = b.finish();

    z3::context zctx;
    Z3LoweringContext lctx(zctx, *schema);
    attach_test_sym_lowerer(lctx, *schema);

    auto r1 = lctx.lower_expr(*mod, neq);
    ASSERT_TRUE(r1.ok());
    {
        z3::solver s(zctx);
        s.add(*r1.expr);
        ASSERT_EQ(s.check(), z3::unsat);
    }

    auto r2 = lctx.lower_expr(*mod, gt_25);
    ASSERT_TRUE(r2.ok());
    {
        z3::solver s(zctx);
        s.add(*r2.expr);
        s.add(lctx.int_var("x") >= -1);
        ASSERT_EQ(s.check(), z3::unsat);
    }
    {
        z3::solver s(zctx);
        s.add(*r2.expr);
        s.add(lctx.int_var("x") == -2);
        ASSERT_EQ(s.check(), z3::sat);
    }
}

TEST(in_list_child_and_error_reporting) {
    auto schema = make_test_schema();
    ASSERT_TRUE(schema != nullptr);

    AstBuilder b;
    const NodeId x = b.node(*schema->find_op("test.sym.i64"), NodeCategory::Expr)
                         .attr("name", Value::from_string("x"))
                         .build();
    ValueListEntries nums;
    nums.push_back(Value::from_i64(10));
    nums.push_back(Value::from_i64(20));
    const NodeId list_node = b.node(*schema->find_op("core.literal.list"), NodeCategory::Expr)
                                 .attr("value", Value::from_list(std::move(nums)))
                                 .build();
    const NodeId in_child = b.node(*schema->find_op("core.cmp.in"), NodeCategory::Expr)
                                .child(x)
                                .child(list_node)
                                .build();
    const NodeId unbound = b.node(*schema->find_op("core.control.var"), NodeCategory::Expr)
                               .attr("name", Value::from_string("missing_var"))
                               .build();
    b.add_root(in_child);
    b.add_root(unbound);
    auto mod = b.finish();

    z3::context zctx;
    Z3LoweringContext lctx(zctx, *schema);
    attach_test_sym_lowerer(lctx, *schema);

    auto r_in = lctx.lower_expr(*mod, in_child);
    ASSERT_TRUE(r_in.ok());
    {
        z3::solver s(zctx);
        s.add(*r_in.expr);
        s.add(lctx.int_var("x") == 15);
        ASSERT_EQ(s.check(), z3::unsat);
    }

    auto r_err = lctx.lower_expr(*mod, unbound);
    ASSERT_FALSE(r_err.ok());
    ASSERT_EQ(r_err.error_node, unbound);
}

TEST(core_logic_ite_z3_lowering_and_clamping_proof) {
    auto schema = make_test_schema();
    ASSERT_TRUE(schema != nullptr);

    // clamped = ite(x > 0, x, 0) => prove clamped >= 0 for ALL x (UNSAT for clamped < 0)
    AstBuilder b;
    const NodeId x = b.node(*schema->find_op("test.sym.i64"), NodeCategory::Expr)
                         .attr("name", Value::from_string("x"))
                         .build();
    const NodeId zero = b.node(*schema->find_op("core.literal.i64"), NodeCategory::Expr)
                            .attr("value", Value::from_i64(0))
                            .build();
    const NodeId gt0 = b.node(*schema->find_op("core.cmp.gt"), NodeCategory::Expr)
                           .child(x)
                           .child(zero)
                           .build();
    const NodeId clamped = b.node(*schema->find_op("core.logic.ite"), NodeCategory::Expr)
                               .child(gt0)
                               .child(x)
                               .child(zero)
                               .build();
    b.add_root(clamped);
    auto mod = b.finish();

    z3::context zctx;
    Z3LoweringContext lctx(zctx, *schema);
    attach_test_sym_lowerer(lctx, *schema);

    auto r = lctx.lower_expr(*mod, clamped);
    ASSERT_TRUE(r.ok());
    z3::solver s(zctx);
    s.add(*r.expr < 0);
    ASSERT_EQ(s.check(), z3::unsat);
}
