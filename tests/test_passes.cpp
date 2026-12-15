#include "dendron/ast.hpp"
#include "dendron/dialects.hpp"
#include "dendron/pass.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/validator.hpp"
#include "dendron/value.hpp"
#include "test_main.hpp"

#include <cmath>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <vector>

using namespace dendron;

namespace {

std::shared_ptr<const Schema> make_core_schema() {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto res = reg.freeze();
    assert(res.ok());
    return std::move(res.value());
}

OpId op_of(const Schema& schema, std::string_view name) {
    auto id = schema.find_op(name);
    assert(id.has_value());
    return *id;
}

bool has_error(const std::vector<Diagnostic>& diags, ErrorCode code) {
    for (const auto& d : diags) {
        if (d.severity == Severity::Error && d.code == code) {
            return true;
        }
    }
    return false;
}

}  // namespace

TEST(register_all_core_dialects_freeze_cleanly) {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto res = reg.freeze();
    ASSERT_TRUE(res.ok());
    const Schema& schema = *res.value();

    ASSERT_EQ(schema.dialects().size(), 5u);
    ASSERT_NE(schema.fingerprint(), 0ULL);

    // core.literal (8 ops)
    ASSERT_TRUE(schema.find_op("core.literal.null").has_value());
    ASSERT_TRUE(schema.find_op("core.literal.bool").has_value());
    ASSERT_TRUE(schema.find_op("core.literal.i64").has_value());
    ASSERT_TRUE(schema.find_op("core.literal.f64").has_value());
    ASSERT_TRUE(schema.find_op("core.literal.str").has_value());
    ASSERT_TRUE(schema.find_op("core.literal.bytes").has_value());
    ASSERT_TRUE(schema.find_op("core.literal.list").has_value());
    ASSERT_TRUE(schema.find_op("core.literal.map").has_value());

    // core.logic (3 ops)
    ASSERT_TRUE(schema.find_op("core.logic.all_of").has_value());
    ASSERT_TRUE(schema.find_op("core.logic.any_of").has_value());
    ASSERT_TRUE(schema.find_op("core.logic.not").has_value());

    // core.cmp (9 ops)
    ASSERT_TRUE(schema.find_op("core.cmp.eq").has_value());
    ASSERT_TRUE(schema.find_op("core.cmp.neq").has_value());
    ASSERT_TRUE(schema.find_op("core.cmp.lt").has_value());
    ASSERT_TRUE(schema.find_op("core.cmp.lte").has_value());
    ASSERT_TRUE(schema.find_op("core.cmp.gt").has_value());
    ASSERT_TRUE(schema.find_op("core.cmp.gte").has_value());
    ASSERT_TRUE(schema.find_op("core.cmp.in").has_value());
    ASSERT_TRUE(schema.find_op("core.cmp.prefix").has_value());
    ASSERT_TRUE(schema.find_op("core.cmp.between").has_value());

    // core.arith (5 ops)
    ASSERT_TRUE(schema.find_op("core.arith.add").has_value());
    ASSERT_TRUE(schema.find_op("core.arith.sub").has_value());
    ASSERT_TRUE(schema.find_op("core.arith.mul").has_value());
    ASSERT_TRUE(schema.find_op("core.arith.div").has_value());
    ASSERT_TRUE(schema.find_op("core.arith.neg").has_value());

    // core.control (9 ops)
    ASSERT_TRUE(schema.find_op("core.control.seq").has_value());
    ASSERT_TRUE(schema.find_op("core.control.if").has_value());
    ASSERT_TRUE(schema.find_op("core.control.let").has_value());
    ASSERT_TRUE(schema.find_op("core.control.var").has_value());
    ASSERT_TRUE(schema.find_op("core.control.for_each").has_value());
    ASSERT_TRUE(schema.find_op("core.control.return").has_value());
    ASSERT_TRUE(schema.find_op("core.control.break").has_value());
    ASSERT_TRUE(schema.find_op("core.control.halt").has_value());
    ASSERT_TRUE(schema.find_op("core.control.delay").has_value());

    ASSERT_EQ(schema.op_count(), 34u);
}

TEST(core_arith_type_inference) {
    auto schema = make_core_schema();
    const OpId op_i64 = op_of(*schema, "core.literal.i64");
    const OpId op_f64 = op_of(*schema, "core.literal.f64");
    const OpId op_bool = op_of(*schema, "core.literal.bool");
    const OpId op_str = op_of(*schema, "core.literal.str");
    const OpId op_var = op_of(*schema, "core.control.var");
    const OpId op_add = op_of(*schema, "core.arith.add");
    const OpId op_neg = op_of(*schema, "core.arith.neg");

    // int + int -> int
    {
        AstBuilder b;
        NodeId l = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
        NodeId r = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(3)).build();
        NodeId add = b.node(op_add, NodeCategory::Expr).child(l).child(r).build();
        b.add_root(add);
        AstModule mod = b.build_mutable();
        auto res = Validator::validate(mod, *schema);
        ASSERT_TRUE(res.ok());
        ASSERT_EQ(mod.nodes[add].resolved_type, kTypeInt64);
    }

    // int + f64 -> f64
    {
        AstBuilder b;
        NodeId l = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
        NodeId r = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(3.5)).build();
        NodeId add = b.node(op_add, NodeCategory::Expr).child(l).child(r).build();
        b.add_root(add);
        AstModule mod = b.build_mutable();
        auto res = Validator::validate(mod, *schema);
        ASSERT_TRUE(res.ok());
        ASSERT_EQ(mod.nodes[add].resolved_type, kTypeFloat64);
    }

    // int + any -> any; f64 + any -> f64
    {
        AstBuilder b;
        NodeId i = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId f = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(1.0)).build();
        NodeId v = b.node(op_var, NodeCategory::Expr).attr("name", Value::from_string("x")).build();
        NodeId add_ia = b.node(op_add, NodeCategory::Expr).child(i).child(v).build();
        NodeId add_fa = b.node(op_add, NodeCategory::Expr).child(f).child(v).build();
        b.add_root(add_ia);
        b.add_root(add_fa);
        AstModule mod = b.build_mutable();
        auto res = Validator::validate(mod, *schema);
        ASSERT_TRUE(res.ok());
        ASSERT_EQ(mod.nodes[add_ia].resolved_type, kTypeAny);
        ASSERT_EQ(mod.nodes[add_fa].resolved_type, kTypeFloat64);
    }

    // int + bool -> TypeMismatch
    {
        AstBuilder b;
        NodeId l = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
        NodeId r = b.node(op_bool, NodeCategory::Expr).attr("value", Value::from_bool(true)).build();
        NodeId add = b.node(op_add, NodeCategory::Expr).child(l).child(r).build();
        b.add_root(add);
        AstModule mod = b.build_mutable();
        auto res = Validator::validate(mod, *schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res.diagnostics, ErrorCode::TypeMismatch));
    }

    // neg(str) -> TypeMismatch; neg(i64) -> i64; neg(f64) -> f64
    {
        AstBuilder b;
        NodeId s = b.node(op_str, NodeCategory::Expr).attr("value", Value::from_string("hi")).build();
        NodeId neg_s = b.node(op_neg, NodeCategory::Expr).child(s).build();
        b.add_root(neg_s);
        AstModule mod = b.build_mutable();
        auto res = Validator::validate(mod, *schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res.diagnostics, ErrorCode::TypeMismatch));
    }
    {
        AstBuilder b;
        NodeId i = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(5)).build();
        NodeId f = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(2.5)).build();
        NodeId neg_i = b.node(op_neg, NodeCategory::Expr).child(i).build();
        NodeId neg_f = b.node(op_neg, NodeCategory::Expr).child(f).build();
        b.add_root(neg_i);
        b.add_root(neg_f);
        AstModule mod = b.build_mutable();
        auto res = Validator::validate(mod, *schema);
        ASSERT_TRUE(res.ok());
        ASSERT_EQ(mod.nodes[neg_i].resolved_type, kTypeInt64);
        ASSERT_EQ(mod.nodes[neg_f].resolved_type, kTypeFloat64);
    }
}

TEST(core_cmp_in_domain_validator) {
    auto schema = make_core_schema();
    const OpId op_str = op_of(*schema, "core.literal.str");
    const OpId op_list = op_of(*schema, "core.literal.list");
    const OpId op_in = op_of(*schema, "core.cmp.in");

    // Missing both rhs and set -> DomainValidationFailed
    {
        AstBuilder b;
        NodeId lhs = b.node(op_str, NodeCategory::Expr).attr("value", Value::from_string("a")).build();
        NodeId in_node = b.node(op_in, NodeCategory::Expr).child(lhs).build();
        b.add_root(in_node);
        AstModule mod = b.build_mutable();
        auto res = Validator::validate(mod, *schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res.diagnostics, ErrorCode::DomainValidationFailed));
    }

    // With set attr only -> OK
    {
        AstBuilder b;
        NodeId lhs = b.node(op_str, NodeCategory::Expr).attr("value", Value::from_string("a")).build();
        NodeId in_node = b.node(op_in, NodeCategory::Expr)
                             .child(lhs)
                             .attr("set", Value::from_list({Value::from_string("a")}))
                             .build();
        b.add_root(in_node);
        AstModule mod = b.build_mutable();
        auto res = Validator::validate(mod, *schema);
        ASSERT_TRUE(res.ok());
        ASSERT_EQ(mod.nodes[in_node].resolved_type, kTypeBool);
    }

    // With rhs child only -> OK
    {
        AstBuilder b;
        NodeId lhs = b.node(op_str, NodeCategory::Expr).attr("value", Value::from_string("a")).build();
        NodeId rhs = b.node(op_list, NodeCategory::Expr)
                         .attr("value", Value::from_list({Value::from_string("a")}))
                         .build();
        NodeId in_node = b.node(op_in, NodeCategory::Expr).child(lhs).child(rhs).build();
        b.add_root(in_node);
        AstModule mod = b.build_mutable();
        auto res = Validator::validate(mod, *schema);
        ASSERT_TRUE(res.ok());
        ASSERT_EQ(mod.nodes[in_node].resolved_type, kTypeBool);
    }
}

TEST(bind_locals_scoping_shadowing_and_for_each) {
    auto schema = make_core_schema();
    const OpId op_i64 = op_of(*schema, "core.literal.i64");
    const OpId op_list = op_of(*schema, "core.literal.list");
    const OpId op_add = op_of(*schema, "core.arith.add");
    const OpId op_seq = op_of(*schema, "core.control.seq");
    const OpId op_let = op_of(*schema, "core.control.let");
    const OpId op_var = op_of(*schema, "core.control.var");
    const OpId op_for = op_of(*schema, "core.control.for_each");
    const OpId op_ret = op_of(*schema, "core.control.return");

    AstBuilder b;
    // seq {
    //   let x = 10               -> slot 0
    //   for_each item in [1,2] { -> slot 1
    //     seq {
    //       let x = x + item     -> init uses outer x (slot 0) + item (slot 1); binds inner x (slot 2)
    //       return x             -> uses inner x (slot 2)
    //     }
    //   }
    //   return x                 -> uses outer x (slot 0)
    // }
    NodeId lit10 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(10)).build();
    NodeId let_outer_x = b.node(op_let, NodeCategory::Stmt)
                             .attr("name", Value::from_string("x"))
                             .child(lit10)
                             .build();

    NodeId var_outer_x_in_init = b.node(op_var, NodeCategory::Expr)
                                     .attr("name", Value::from_string("x"))
                                     .build();
    NodeId var_item = b.node(op_var, NodeCategory::Expr)
                          .attr("name", Value::from_string("item"))
                          .build();
    NodeId sum = b.node(op_add, NodeCategory::Expr)
                     .child(var_outer_x_in_init)
                     .child(var_item)
                     .build();
    NodeId let_inner_x = b.node(op_let, NodeCategory::Stmt)
                             .attr("name", Value::from_string("x"))
                             .child(sum)
                             .build();
    NodeId var_inner_x = b.node(op_var, NodeCategory::Expr)
                             .attr("name", Value::from_string("x"))
                             .build();
    NodeId ret_inner = b.node(op_ret, NodeCategory::Stmt).child(var_inner_x).build();
    NodeId inner_seq = b.node(op_seq, NodeCategory::Stmt)
                           .child(let_inner_x)
                           .child(ret_inner)
                           .build();

    NodeId items = b.node(op_list, NodeCategory::Expr)
                       .attr("value", Value::from_list({Value::from_i64(1), Value::from_i64(2)}))
                       .build();
    NodeId loop = b.node(op_for, NodeCategory::Stmt)
                      .attr("var", Value::from_string("item"))
                      .child(items)
                      .child(inner_seq)
                      .build();

    NodeId var_outer_x_after = b.node(op_var, NodeCategory::Expr)
                                   .attr("name", Value::from_string("x"))
                                   .build();
    NodeId ret_outer = b.node(op_ret, NodeCategory::Stmt).child(var_outer_x_after).build();
    NodeId root_seq = b.node(op_seq, NodeCategory::Stmt)
                          .child(let_outer_x)
                          .child(loop)
                          .child(ret_outer)
                          .build();
    b.add_root(root_seq);

    AstModule mod = b.build_mutable();
    ASSERT_TRUE(Validator::validate(mod, *schema).ok());
    ValidationResult bind_res = bind_locals(mod, *schema);
    ASSERT_TRUE(bind_res.ok());

    ASSERT_EQ(mod.nodes[let_outer_x].local_slot, 0u);
    ASSERT_EQ(mod.nodes[loop].local_slot, 1u);
    ASSERT_EQ(mod.nodes[var_outer_x_in_init].local_slot, 0u);
    ASSERT_EQ(mod.nodes[var_item].local_slot, 1u);
    ASSERT_EQ(mod.nodes[let_inner_x].local_slot, 2u);
    ASSERT_EQ(mod.nodes[var_inner_x].local_slot, 2u);
    ASSERT_EQ(mod.nodes[var_outer_x_after].local_slot, 0u);
}

TEST(bind_locals_unbound_and_out_of_scope_errors) {
    auto schema = make_core_schema();
    const OpId op_i64 = op_of(*schema, "core.literal.i64");
    const OpId op_bool = op_of(*schema, "core.literal.bool");
    const OpId op_seq = op_of(*schema, "core.control.seq");
    const OpId op_if = op_of(*schema, "core.control.if");
    const OpId op_let = op_of(*schema, "core.control.let");
    const OpId op_var = op_of(*schema, "core.control.var");
    const OpId op_ret = op_of(*schema, "core.control.return");

    // Variable defined inside `if` branch is out of scope afterwards
    AstBuilder b;
    NodeId cond = b.node(op_bool, NodeCategory::Expr).attr("value", Value::from_bool(true)).build();
    NodeId val = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(7)).build();
    NodeId let_secret = b.node(op_let, NodeCategory::Stmt)
                            .attr("name", Value::from_string("secret"))
                            .child(val)
                            .build();
    NodeId if_node = b.node(op_if, NodeCategory::Stmt).child(cond).child(let_secret).build();

    SourceSpan bad_span{42, 9, "rule.dendron"};
    NodeId bad_var = b.node(op_var, NodeCategory::Expr)
                         .attr("name", Value::from_string("secret"))
                         .span(bad_span)
                         .build();
    NodeId ret = b.node(op_ret, NodeCategory::Stmt).child(bad_var).build();
    NodeId root = b.node(op_seq, NodeCategory::Stmt).child(if_node).child(ret).build();
    b.add_root(root);

    AstModule mod = b.build_mutable();
    ASSERT_TRUE(Validator::validate(mod, *schema).ok());
    ValidationResult bind_res = bind_locals(mod, *schema);
    ASSERT_FALSE(bind_res.ok());
    ASSERT_EQ(bind_res.diagnostics.size(), 1u);
    ASSERT_EQ(bind_res.diagnostics[0].code, ErrorCode::UnboundVariable);
    ASSERT_EQ(bind_res.diagnostics[0].node_id, bad_var);
    ASSERT_EQ(bind_res.diagnostics[0].span, bad_span);
}

TEST(constant_fold_arith_logic_cmp_and_if) {
    auto schema = make_core_schema();
    const OpId op_i64 = op_of(*schema, "core.literal.i64");
    const OpId op_f64 = op_of(*schema, "core.literal.f64");
    const OpId op_bool = op_of(*schema, "core.literal.bool");
    const OpId op_add = op_of(*schema, "core.arith.add");
    const OpId op_div = op_of(*schema, "core.arith.div");
    const OpId op_neg = op_of(*schema, "core.arith.neg");
    const OpId op_not = op_of(*schema, "core.logic.not");
    const OpId op_all = op_of(*schema, "core.logic.all_of");
    const OpId op_any = op_of(*schema, "core.logic.any_of");
    const OpId op_lt = op_of(*schema, "core.cmp.lt");
    const OpId op_if = op_of(*schema, "core.control.if");
    const OpId op_seq = op_of(*schema, "core.control.seq");
    const OpId op_halt = op_of(*schema, "core.control.halt");
    const OpId op_break = op_of(*schema, "core.control.break");

    // 1. add(2, 3) -> 5
    {
        AstBuilder b;
        NodeId l = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
        NodeId r = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(3)).build();
        NodeId add = b.node(op_add, NodeCategory::Expr).child(l).child(r).build();
        b.add_root(add);
        AstModule mod = b.build_mutable();
        auto folded = constant_fold(mod, *schema);
        ASSERT_TRUE(folded.ok());
        const AstModule& out = folded.value();
        ASSERT_EQ(out.roots.size(), 1u);
        NodeView root(&out, out.roots[0]);
        ASSERT_EQ(root.op(), op_i64);
        const AttrEntry* val = root.find_attr("value");
        ASSERT_TRUE(val != nullptr);
        ASSERT_EQ(val->value.as_i64(), 5);
    }

    // 2. div(10, 0) and div(INT64_MIN, -1) and neg(INT64_MIN) left unfolded
    {
        AstBuilder b;
        NodeId n10 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(10)).build();
        NodeId n0 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(0)).build();
        NodeId div0 = b.node(op_div, NodeCategory::Expr).child(n10).child(n0).build();

        NodeId nmin = b.node(op_i64, NodeCategory::Expr)
                          .attr("value", Value::from_i64(std::numeric_limits<int64_t>::min()))
                          .build();
        NodeId nm1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(-1)).build();
        NodeId div_ovf = b.node(op_div, NodeCategory::Expr).child(nmin).child(nm1).build();
        NodeId neg_ovf = b.node(op_neg, NodeCategory::Expr).child(nmin).build();

        NodeId f10 = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(10.0)).build();
        NodeId f0 = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(0.0)).build();
        NodeId fdiv0 = b.node(op_div, NodeCategory::Expr).child(f10).child(f0).build();

        b.add_root(div0);
        b.add_root(div_ovf);
        b.add_root(neg_ovf);
        b.add_root(fdiv0);

        AstModule mod = b.build_mutable();
        auto folded = constant_fold(mod, *schema);
        ASSERT_TRUE(folded.ok());
        const AstModule& out = folded.value();
        ASSERT_EQ(NodeView(&out, out.roots[0]).op(), op_div);
        ASSERT_EQ(NodeView(&out, out.roots[1]).op(), op_div);
        ASSERT_EQ(NodeView(&out, out.roots[2]).op(), op_neg);
        ASSERT_EQ(NodeView(&out, out.roots[3]).op(), op_div);
    }

    // 3. not(true) -> false; all_of(true, false) -> false; any_of(false, true) -> true; lt(2, 5) -> true
    {
        AstBuilder b;
        NodeId t = b.node(op_bool, NodeCategory::Expr).attr("value", Value::from_bool(true)).build();
        NodeId f = b.node(op_bool, NodeCategory::Expr).attr("value", Value::from_bool(false)).build();
        NodeId not_t = b.node(op_not, NodeCategory::Expr).child(t).build();
        NodeId all_tf = b.node(op_all, NodeCategory::Expr).child(t).child(f).build();
        NodeId any_ft = b.node(op_any, NodeCategory::Expr).child(f).child(t).build();

        NodeId n2 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
        NodeId n5 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(5)).build();
        NodeId cmp_lt = b.node(op_lt, NodeCategory::Expr).child(n2).child(n5).build();

        b.add_root(not_t);
        b.add_root(all_tf);
        b.add_root(any_ft);
        b.add_root(cmp_lt);

        AstModule mod = b.build_mutable();
        auto folded = constant_fold(mod, *schema);
        ASSERT_TRUE(folded.ok());
        const AstModule& out = folded.value();
        ASSERT_EQ(NodeView(&out, out.roots[0]).op(), op_bool);
        ASSERT_EQ(NodeView(&out, out.roots[0]).find_attr("value")->value.as_bool(), false);
        ASSERT_EQ(NodeView(&out, out.roots[1]).op(), op_bool);
        ASSERT_EQ(NodeView(&out, out.roots[1]).find_attr("value")->value.as_bool(), false);
        ASSERT_EQ(NodeView(&out, out.roots[2]).op(), op_bool);
        ASSERT_EQ(NodeView(&out, out.roots[2]).find_attr("value")->value.as_bool(), true);
        ASSERT_EQ(NodeView(&out, out.roots[3]).op(), op_bool);
        ASSERT_EQ(NodeView(&out, out.roots[3]).find_attr("value")->value.as_bool(), true);
    }

    // 4. if(true, halt, break) -> halt; if(false, halt, break) -> break; if(false, halt) -> empty seq
    {
        AstBuilder b;
        NodeId t = b.node(op_bool, NodeCategory::Expr).attr("value", Value::from_bool(true)).build();
        NodeId f = b.node(op_bool, NodeCategory::Expr).attr("value", Value::from_bool(false)).build();
        NodeId h = b.node(op_halt, NodeCategory::Stmt).build();
        NodeId brk = b.node(op_break, NodeCategory::Stmt).build();

        NodeId if_true = b.node(op_if, NodeCategory::Stmt).child(t).child(h).child(brk).build();
        NodeId if_false_else = b.node(op_if, NodeCategory::Stmt).child(f).child(h).child(brk).build();
        NodeId if_false_no_else = b.node(op_if, NodeCategory::Stmt).child(f).child(h).build();

        b.add_root(if_true);
        b.add_root(if_false_else);
        b.add_root(if_false_no_else);

        AstModule mod = b.build_mutable();
        auto folded = constant_fold(mod, *schema);
        ASSERT_TRUE(folded.ok());
        const AstModule& out = folded.value();

        ASSERT_EQ(NodeView(&out, out.roots[0]).op(), op_halt);
        ASSERT_EQ(NodeView(&out, out.roots[1]).op(), op_break);
        NodeView empty_seq(&out, out.roots[2]);
        ASSERT_EQ(empty_seq.op(), op_seq);
        ASSERT_EQ(empty_seq.children().size(), 0u);
    }
}

TEST(constant_fold_preserves_metadata_spans_and_ui_attrs) {
    auto schema = make_core_schema();
    const OpId op_var = op_of(*schema, "core.control.var");

    AstBuilder b;
    SourceSpan sp{12, 4, "ui_rule.dendron"};
    Value ui_map = Value::from_map({{"x", Value::from_i64(100)}, {"y", Value::from_i64(200)}});
    NodeId v = b.node(op_var, NodeCategory::Expr)
                   .attr("name", Value::from_string("score"))
                   .attr("ui", ui_map)
                   .span(sp)
                   .build();
    b.add_root(v);

    AstModule mod = b.build_mutable();
    mod.nodes[v].resolved_type = kTypeInt64;
    mod.nodes[v].local_slot = 7;

    auto folded = constant_fold(mod, *schema);
    ASSERT_TRUE(folded.ok());
    const AstModule& out = folded.value();
    NodeView nv(&out, out.roots[0]);
    ASSERT_EQ(nv.op(), op_var);
    ASSERT_EQ(nv.resolved_type(), kTypeInt64);
    ASSERT_EQ(nv.local_slot(), 7u);
    ASSERT_TRUE(nv.span() != nullptr);
    ASSERT_EQ(*nv.span(), sp);
    const AttrEntry* ui = nv.find_attr("ui");
    ASSERT_TRUE(ui != nullptr);
    ASSERT_EQ(ui->value.type_id(), kTypeMap);
    ASSERT_TRUE(ui->value.map_get("x") != nullptr);
    ASSERT_EQ(ui->value.map_get("x")->as_i64(), 100);
}

TEST(normalize_in_sets_sorts_and_deduplicates) {
    auto schema = make_core_schema();
    const OpId op_str = op_of(*schema, "core.literal.str");
    const OpId op_in = op_of(*schema, "core.cmp.in");

    AstBuilder b;
    NodeId lhs = b.node(op_str, NodeCategory::Expr).attr("value", Value::from_string("m")).build();
    Value raw_set = Value::from_list({
        Value::from_string("z"),
        Value::from_string("a"),
        Value::from_string("m"),
        Value::from_string("a"),
    });
    SourceSpan sp{5, 1, "in.dendron"};
    NodeId in_node = b.node(op_in, NodeCategory::Expr)
                         .child(lhs)
                         .attr("set", raw_set)
                         .span(sp)
                         .build();
    b.add_root(in_node);

    AstModule mod = b.build_mutable();
    auto normalized = normalize_in_sets(mod, *schema);
    ASSERT_TRUE(normalized.ok());
    const AstModule& out = normalized.value();

    NodeView nv(&out, out.roots[0]);
    ASSERT_EQ(nv.op(), op_in);
    ASSERT_TRUE(nv.span() != nullptr);
    ASSERT_EQ(*nv.span(), sp);
    const AttrEntry* set_attr = nv.find_attr("set");
    ASSERT_TRUE(set_attr != nullptr);
    const ValueList& list = set_attr->value.as_list();
    ASSERT_TRUE(list != nullptr);
    ASSERT_EQ(list->size(), 3u);
    ASSERT_EQ((*list)[0].as_string_view(), "a");
    ASSERT_EQ((*list)[1].as_string_view(), "m");
    ASSERT_EQ((*list)[2].as_string_view(), "z");
}

TEST(pass_manager_chains_transforms_validation_and_bind_locals) {
    auto schema = make_core_schema();
    const OpId op_i64 = op_of(*schema, "core.literal.i64");
    const OpId op_str = op_of(*schema, "core.literal.str");
    const OpId op_bool = op_of(*schema, "core.literal.bool");
    const OpId op_add = op_of(*schema, "core.arith.add");
    const OpId op_in = op_of(*schema, "core.cmp.in");
    const OpId op_seq = op_of(*schema, "core.control.seq");
    const OpId op_if = op_of(*schema, "core.control.if");
    const OpId op_let = op_of(*schema, "core.control.let");
    const OpId op_var = op_of(*schema, "core.control.var");
    const OpId op_ret = op_of(*schema, "core.control.return");
    const OpId op_halt = op_of(*schema, "core.control.halt");

    // Program:
    // seq {
    //   let k = 2 + 3
    //   if (true) {
    //     return (k in ["z", "a", "m", "a"])
    //   } else {
    //     halt
    //   }
    // }
    AstBuilder b;
    NodeId n2 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
    NodeId n3 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(3)).build();
    NodeId add = b.node(op_add, NodeCategory::Expr).child(n2).child(n3).build();
    NodeId let_k = b.node(op_let, NodeCategory::Stmt)
                       .attr("name", Value::from_string("k"))
                       .child(add)
                       .build();

    NodeId var_k = b.node(op_var, NodeCategory::Expr)
                       .attr("name", Value::from_string("k"))
                       .build();
    Value raw_set = Value::from_list({
        Value::from_string("z"),
        Value::from_string("a"),
        Value::from_string("m"),
        Value::from_string("a"),
    });
    NodeId in_expr = b.node(op_in, NodeCategory::Expr)
                         .child(var_k)
                         .attr("set", raw_set)
                         .build();
    NodeId ret = b.node(op_ret, NodeCategory::Stmt).child(in_expr).build();
    NodeId halt = b.node(op_halt, NodeCategory::Stmt).build();
    NodeId cond = b.node(op_bool, NodeCategory::Expr).attr("value", Value::from_bool(true)).build();
    NodeId if_stmt = b.node(op_if, NodeCategory::Stmt).child(cond).child(ret).child(halt).build();
    NodeId root = b.node(op_seq, NodeCategory::Stmt).child(let_k).child(if_stmt).build();
    b.add_root(root);

    AstModule input = b.build_mutable();

    PassManager pm;
    pm.add_transform(&constant_fold);
    pm.add_transform(&normalize_in_sets);
    pm.enable_bind_locals(true);

    auto res = pm.run(input, *schema);
    ASSERT_TRUE(res.ok());
    std::shared_ptr<const AstModule> sealed = res.value();
    ASSERT_TRUE(sealed != nullptr);
    ASSERT_EQ(sealed->schema_fingerprint, schema->fingerprint());
    ASSERT_EQ(sealed->roots.size(), 1u);

    NodeView root_view(sealed.get(), sealed->roots[0]);
    ASSERT_EQ(root_view.op(), op_seq);
    ASSERT_EQ(root_view.children().size(), 2u);

    // Child 0: let k = 5 (folded from 2 + 3), local_slot == 0
    NodeView let_view(sealed.get(), root_view.children()[0]);
    ASSERT_EQ(let_view.op(), op_let);
    ASSERT_EQ(let_view.local_slot(), 0u);
    NodeView init_view(sealed.get(), let_view.children()[0]);
    ASSERT_EQ(init_view.op(), op_i64);
    ASSERT_EQ(init_view.find_attr("value")->value.as_i64(), 5);
    ASSERT_EQ(init_view.resolved_type(), kTypeInt64);

    // Child 1: folded from `if(true, ret, halt)` directly to `ret`
    NodeView ret_view(sealed.get(), root_view.children()[1]);
    ASSERT_EQ(ret_view.op(), op_ret);
    NodeView in_view(sealed.get(), ret_view.children()[0]);
    ASSERT_EQ(in_view.op(), op_in);
    ASSERT_EQ(in_view.resolved_type(), kTypeBool);

    // var k bound to local_slot 0
    NodeView var_view(sealed.get(), in_view.children()[0]);
    ASSERT_EQ(var_view.op(), op_var);
    ASSERT_EQ(var_view.local_slot(), 0u);

    // set sorted and deduplicated
    const ValueList& sorted_set = in_view.find_attr("set")->value.as_list();
    ASSERT_TRUE(sorted_set != nullptr);
    ASSERT_EQ(sorted_set->size(), 3u);
    ASSERT_EQ((*sorted_set)[0].as_string_view(), "a");
    ASSERT_EQ((*sorted_set)[1].as_string_view(), "m");
    ASSERT_EQ((*sorted_set)[2].as_string_view(), "z");

    // Unused variable op_str check to keep compiler happy & verify zero-transform PassManager path
    AstBuilder b2;
    NodeId s = b2.node(op_str, NodeCategory::Expr).attr("value", Value::from_string("ok")).build();
    b2.add_root(s);
    AstModule input2 = b2.build_mutable();
    PassManager pm_empty;
    auto res2 = pm_empty.run(input2, *schema);
    ASSERT_TRUE(res2.ok());
    ASSERT_EQ(res2.value()->schema_fingerprint, schema->fingerprint());
    ASSERT_EQ(NodeView(res2.value().get(), res2.value()->roots[0]).find_attr("value")->value.as_string_view(), "ok");
}
