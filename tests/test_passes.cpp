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
    ASSERT_TRUE(schema.find_op("core.logic.ite").has_value());

    ASSERT_EQ(schema.op_count(), 35u);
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

TEST(constant_fold_if_with_let_branch_preserves_outer_scope) {
    auto schema = make_core_schema();
    const OpId op_i64 = op_of(*schema, "core.literal.i64");
    const OpId op_bool = op_of(*schema, "core.literal.bool");
    const OpId op_seq = op_of(*schema, "core.control.seq");
    const OpId op_if = op_of(*schema, "core.control.if");
    const OpId op_let = op_of(*schema, "core.control.let");
    const OpId op_var = op_of(*schema, "core.control.var");
    const OpId op_ret = op_of(*schema, "core.control.return");

    // seq {
    //   let x = 1
    //   if (true) { let x = 2 }
    //   return x    // MUST still bind to outer x (slot 0), NOT inner x (slot 1)!
    // }
    AstBuilder b;
    NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
    NodeId let1 = b.node(op_let, NodeCategory::Stmt)
                      .attr("name", Value::from_string("x"))
                      .child(n1)
                      .build();

    NodeId t = b.node(op_bool, NodeCategory::Expr).attr("value", Value::from_bool(true)).build();
    NodeId n2 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
    NodeId let2 = b.node(op_let, NodeCategory::Stmt)
                      .attr("name", Value::from_string("x"))
                      .child(n2)
                      .build();
    NodeId if_stmt = b.node(op_if, NodeCategory::Stmt).child(t).child(let2).build();

    NodeId var_x = b.node(op_var, NodeCategory::Expr).attr("name", Value::from_string("x")).build();
    NodeId ret = b.node(op_ret, NodeCategory::Stmt).child(var_x).build();

    NodeId root = b.node(op_seq, NodeCategory::Stmt)
                      .child(let1)
                      .child(if_stmt)
                      .child(ret)
                      .build();
    b.add_root(root);

    AstModule input = b.build_mutable();

    PassManager pm;
    pm.add_transform(&constant_fold);
    pm.enable_bind_locals(true);

    auto res = pm.run(input, *schema);
    ASSERT_TRUE(res.ok());
    const AstModule& sealed = *res.value();

    NodeView root_v(&sealed, sealed.roots[0]);
    ASSERT_EQ(root_v.op(), op_seq);
    ASSERT_EQ(root_v.children().size(), 3u);

    NodeView outer_let_v(&sealed, root_v.children()[0]);
    ASSERT_EQ(outer_let_v.op(), op_let);
    ASSERT_EQ(outer_let_v.local_slot(), 0u);

    // Folded if(true, let x = 2) must be wrapped in a 1-child seq!
    NodeView wrapped_seq_v(&sealed, root_v.children()[1]);
    ASSERT_EQ(wrapped_seq_v.op(), op_seq);
    ASSERT_EQ(wrapped_seq_v.children().size(), 1u);
    NodeView inner_let_v(&sealed, wrapped_seq_v.children()[0]);
    ASSERT_EQ(inner_let_v.op(), op_let);
    ASSERT_EQ(inner_let_v.local_slot(), 1u);

    // return x must resolve to outer x (slot 0)
    NodeView ret_v(&sealed, root_v.children()[2]);
    NodeView var_v(&sealed, ret_v.children()[0]);
    ASSERT_EQ(var_v.op(), op_var);
    ASSERT_EQ(var_v.local_slot(), 0u);
}

TEST(constant_fold_compacts_nodes_guards_overflow_and_cmp_semantics) {
    auto schema = make_core_schema();
    const OpId op_i64 = op_of(*schema, "core.literal.i64");
    const OpId op_f64 = op_of(*schema, "core.literal.f64");
    const OpId op_bool = op_of(*schema, "core.literal.bool");
    const OpId op_str = op_of(*schema, "core.literal.str");
    const OpId op_add = op_of(*schema, "core.arith.add");
    const OpId op_sub = op_of(*schema, "core.arith.sub");
    const OpId op_mul = op_of(*schema, "core.arith.mul");
    const OpId op_eq = op_of(*schema, "core.cmp.eq");
    const OpId op_neq = op_of(*schema, "core.cmp.neq");
    const OpId op_lt = op_of(*schema, "core.cmp.lt");
    const OpId op_lte = op_of(*schema, "core.cmp.lte");
    const OpId op_gt = op_of(*schema, "core.cmp.gt");
    const OpId op_gte = op_of(*schema, "core.cmp.gte");

    // 1. add(2, 3) compacts to exactly 1 node
    {
        AstBuilder b;
        NodeId n2 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
        NodeId n3 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(3)).build();
        NodeId add = b.node(op_add, NodeCategory::Expr).child(n2).child(n3).build();
        b.add_root(add);
        AstModule mod = b.build_mutable();
        ASSERT_EQ(mod.nodes.size(), 3u);

        auto folded = constant_fold(mod, *schema);
        ASSERT_TRUE(folded.ok());
        ASSERT_EQ(folded.value().nodes.size(), 1u);
        ASSERT_EQ(NodeView(&folded.value(), folded.value().roots[0]).op(), op_i64);
        ASSERT_EQ(NodeView(&folded.value(), folded.value().roots[0]).find_attr("value")->value.as_i64(), 5);
    }

    // 2. i64 overflow guards: INT64_MAX + 1, INT64_MIN - 1, INT64_MAX * 2 stay unfolded
    {
        AstBuilder b;
        NodeId imax = b.node(op_i64, NodeCategory::Expr)
                          .attr("value", Value::from_i64(std::numeric_limits<int64_t>::max()))
                          .build();
        NodeId imin = b.node(op_i64, NodeCategory::Expr)
                          .attr("value", Value::from_i64(std::numeric_limits<int64_t>::min()))
                          .build();
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId n2 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();

        NodeId add_ovf = b.node(op_add, NodeCategory::Expr).child(imax).child(n1).build();
        NodeId sub_ovf = b.node(op_sub, NodeCategory::Expr).child(imin).child(n1).build();
        NodeId mul_ovf = b.node(op_mul, NodeCategory::Expr).child(imax).child(n2).build();
        b.add_root(add_ovf);
        b.add_root(sub_ovf);
        b.add_root(mul_ovf);

        AstModule mod = b.build_mutable();
        auto folded = constant_fold(mod, *schema);
        ASSERT_TRUE(folded.ok());
        const AstModule& out = folded.value();
        ASSERT_EQ(NodeView(&out, out.roots[0]).op(), op_add);
        ASSERT_EQ(NodeView(&out, out.roots[1]).op(), op_sub);
        ASSERT_EQ(NodeView(&out, out.roots[2]).op(), op_mul);
    }

    // 3. Mixed i64/f64 promotion, IEEE-754 NaN comparisons, and mismatched non-numeric types
    {
        AstBuilder b;
        const double nan_val = std::numeric_limits<double>::quiet_NaN();
        NodeId i2 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
        NodeId f2 = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(2.0)).build();
        NodeId f25 = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(2.5)).build();
        NodeId fnan = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(nan_val)).build();
        NodeId s2 = b.node(op_str, NodeCategory::Expr).attr("value", Value::from_string("2")).build();

        NodeId eq_mixed = b.node(op_eq, NodeCategory::Expr).child(i2).child(f2).build();
        NodeId lt_mixed = b.node(op_lt, NodeCategory::Expr).child(i2).child(f25).build();
        NodeId nan_eq = b.node(op_eq, NodeCategory::Expr).child(fnan).child(fnan).build();
        NodeId nan_neq = b.node(op_neq, NodeCategory::Expr).child(fnan).child(fnan).build();
        NodeId nan_lt = b.node(op_lt, NodeCategory::Expr).child(fnan).child(f2).build();
        NodeId nan_lte = b.node(op_lte, NodeCategory::Expr).child(fnan).child(f2).build();
        NodeId nan_gt = b.node(op_gt, NodeCategory::Expr).child(fnan).child(f2).build();
        NodeId nan_gte = b.node(op_gte, NodeCategory::Expr).child(fnan).child(f2).build();
        NodeId eq_mismatch = b.node(op_eq, NodeCategory::Expr).child(i2).child(s2).build();

        b.add_root(eq_mixed);
        b.add_root(lt_mixed);
        b.add_root(nan_eq);
        b.add_root(nan_neq);
        b.add_root(nan_lt);
        b.add_root(nan_lte);
        b.add_root(nan_gt);
        b.add_root(nan_gte);
        b.add_root(eq_mismatch);

        AstModule mod = b.build_mutable();
        auto folded = constant_fold(mod, *schema);
        ASSERT_TRUE(folded.ok());
        const AstModule& out = folded.value();

        ASSERT_EQ(NodeView(&out, out.roots[0]).op(), op_bool);
        ASSERT_EQ(NodeView(&out, out.roots[0]).find_attr("value")->value.as_bool(), true);

        ASSERT_EQ(NodeView(&out, out.roots[1]).op(), op_bool);
        ASSERT_EQ(NodeView(&out, out.roots[1]).find_attr("value")->value.as_bool(), true);

        ASSERT_EQ(NodeView(&out, out.roots[2]).op(), op_bool);
        ASSERT_EQ(NodeView(&out, out.roots[2]).find_attr("value")->value.as_bool(), false);

        ASSERT_EQ(NodeView(&out, out.roots[3]).op(), op_bool);
        ASSERT_EQ(NodeView(&out, out.roots[3]).find_attr("value")->value.as_bool(), true);

        ASSERT_EQ(NodeView(&out, out.roots[4]).op(), op_bool);
        ASSERT_EQ(NodeView(&out, out.roots[4]).find_attr("value")->value.as_bool(), false);

        ASSERT_EQ(NodeView(&out, out.roots[5]).op(), op_bool);
        ASSERT_EQ(NodeView(&out, out.roots[5]).find_attr("value")->value.as_bool(), false);

        ASSERT_EQ(NodeView(&out, out.roots[6]).op(), op_bool);
        ASSERT_EQ(NodeView(&out, out.roots[6]).find_attr("value")->value.as_bool(), false);

        ASSERT_EQ(NodeView(&out, out.roots[7]).op(), op_bool);
        ASSERT_EQ(NodeView(&out, out.roots[7]).find_attr("value")->value.as_bool(), false);

        // Mismatched non-numeric types (i64 vs string) are not folded
        ASSERT_EQ(NodeView(&out, out.roots[8]).op(), op_eq);
    }
}

TEST(pass_manager_validates_before_transforms_and_propagates_bind_errors) {
    auto schema = make_core_schema();
    const OpId op_i64 = op_of(*schema, "core.literal.i64");
    const OpId op_bool = op_of(*schema, "core.literal.bool");
    const OpId op_add = op_of(*schema, "core.arith.add");
    const OpId op_if = op_of(*schema, "core.control.if");
    const OpId op_ret = op_of(*schema, "core.control.return");
    const OpId op_var = op_of(*schema, "core.control.var");

    // 1. Dead-branch type error inside if(false, bad_then) MUST be rejected before constant_fold drops it
    {
        AstBuilder b;
        NodeId f = b.node(op_bool, NodeCategory::Expr).attr("value", Value::from_bool(false)).build();
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId bad_add = b.node(op_add, NodeCategory::Expr).child(n1).child(f).build();
        NodeId bad_then = b.node(op_ret, NodeCategory::Stmt).child(bad_add).build();
        NodeId if_stmt = b.node(op_if, NodeCategory::Stmt).child(f).child(bad_then).build();
        b.add_root(if_stmt);
        AstModule input = b.build_mutable();

        PassManager pm;
        pm.add_transform(&constant_fold);
        auto res = pm.run(input, *schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res.diagnostics(), ErrorCode::TypeMismatch));
    }

    // 2. Depth limit exceeded MUST be rejected before transforms run
    {
        AstBuilder b;
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId n2 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
        NodeId add = b.node(op_add, NodeCategory::Expr).child(n1).child(n2).build();
        b.add_root(add);
        AstModule input = b.build_mutable();

        PassManager pm;
        pm.add_transform(&constant_fold);
        ValidationLimits tight_limits;
        tight_limits.max_depth = 1;
        auto res = pm.run(input, *schema, tight_limits);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res.diagnostics(), ErrorCode::DepthLimitExceeded));
    }

    // 3. PassManager propagates bind_locals UnboundVariable error
    {
        AstBuilder b;
        NodeId v = b.node(op_var, NodeCategory::Expr).attr("name", Value::from_string("missing")).build();
        b.add_root(v);
        AstModule input = b.build_mutable();

        PassManager pm;
        pm.enable_bind_locals(true);
        auto res = pm.run(input, *schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res.diagnostics(), ErrorCode::UnboundVariable));
    }
}

TEST(bind_locals_for_each_outer_iterable_delay_per_root_and_dag_conflicts) {
    auto schema = make_core_schema();
    const OpId op_i64 = op_of(*schema, "core.literal.i64");
    const OpId op_list = op_of(*schema, "core.literal.list");
    const OpId op_seq = op_of(*schema, "core.control.seq");
    const OpId op_let = op_of(*schema, "core.control.let");
    const OpId op_var = op_of(*schema, "core.control.var");
    const OpId op_for = op_of(*schema, "core.control.for_each");
    const OpId op_delay = op_of(*schema, "core.control.delay");
    const OpId op_ret = op_of(*schema, "core.control.return");

    // 1. for_each x in x { return x } evaluates iterable `x` in outer scope, body `x` in loop scope
    {
        AstBuilder b;
        NodeId lst = b.node(op_list, NodeCategory::Expr)
                         .attr("value", Value::from_list({Value::from_i64(1)}))
                         .build();
        NodeId let_x = b.node(op_let, NodeCategory::Stmt)
                           .attr("name", Value::from_string("x"))
                           .child(lst)
                           .build();
        NodeId iter_x = b.node(op_var, NodeCategory::Expr)
                            .attr("name", Value::from_string("x"))
                            .build();
        NodeId body_x = b.node(op_var, NodeCategory::Expr)
                            .attr("name", Value::from_string("x"))
                            .build();
        NodeId ret_body = b.node(op_ret, NodeCategory::Stmt).child(body_x).build();
        NodeId loop = b.node(op_for, NodeCategory::Stmt)
                          .attr("var", Value::from_string("x"))
                          .child(iter_x)
                          .child(ret_body)
                          .build();
        NodeId root = b.node(op_seq, NodeCategory::Stmt).child(let_x).child(loop).build();
        b.add_root(root);

        AstModule mod = b.build_mutable();
        ASSERT_TRUE(Validator::validate(mod, *schema).ok());
        ASSERT_TRUE(bind_locals(mod, *schema).ok());
        ASSERT_EQ(mod.nodes[let_x].local_slot, 0u);
        ASSERT_EQ(mod.nodes[iter_x].local_slot, 0u);
        ASSERT_EQ(mod.nodes[loop].local_slot, 1u);
        ASSERT_EQ(mod.nodes[body_x].local_slot, 1u);
    }

    // 2. delay body has its own lexical scope
    {
        AstBuilder b;
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId let_d = b.node(op_let, NodeCategory::Stmt)
                           .attr("name", Value::from_string("d"))
                           .child(n1)
                           .build();
        NodeId delay = b.node(op_delay, NodeCategory::Stmt)
                           .attr("delay_ms", Value::from_i64(100))
                           .child(let_d)
                           .build();
        NodeId var_d = b.node(op_var, NodeCategory::Expr)
                           .attr("name", Value::from_string("d"))
                           .build();
        NodeId ret = b.node(op_ret, NodeCategory::Stmt).child(var_d).build();
        NodeId root = b.node(op_seq, NodeCategory::Stmt).child(delay).child(ret).build();
        b.add_root(root);

        AstModule mod = b.build_mutable();
        ASSERT_TRUE(Validator::validate(mod, *schema).ok());
        auto res = bind_locals(mod, *schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res.diagnostics, ErrorCode::UnboundVariable));
    }

    // 3. Per-root scoping: let in root 0 does NOT leak into root 1
    {
        AstBuilder b;
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId let_r = b.node(op_let, NodeCategory::Stmt)
                           .attr("name", Value::from_string("r"))
                           .child(n1)
                           .build();
        NodeId var_r = b.node(op_var, NodeCategory::Expr)
                           .attr("name", Value::from_string("r"))
                           .build();
        b.add_root(let_r);
        b.add_root(var_r);

        AstModule mod = b.build_mutable();
        ASSERT_TRUE(Validator::validate(mod, *schema).ok());
        auto res = bind_locals(mod, *schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res.diagnostics, ErrorCode::UnboundVariable));
    }

    // 4. DAG-shared var resolving to two different slots emits a diagnostic
    {
        AstBuilder b;
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId n2 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
        NodeId shared_var = b.node(op_var, NodeCategory::Expr)
                                .attr("name", Value::from_string("x"))
                                .build();
        NodeId let1 = b.node(op_let, NodeCategory::Stmt)
                          .attr("name", Value::from_string("x"))
                          .child(n1)
                          .build();
        NodeId ret1 = b.node(op_ret, NodeCategory::Stmt).child(shared_var).build();
        NodeId let2 = b.node(op_let, NodeCategory::Stmt)
                          .attr("name", Value::from_string("x"))
                          .child(n2)
                          .build();
        NodeId ret2 = b.node(op_ret, NodeCategory::Stmt).child(shared_var).build();
        NodeId root = b.node(op_seq, NodeCategory::Stmt)
                          .child(let1)
                          .child(ret1)
                          .child(let2)
                          .child(ret2)
                          .build();
        b.add_root(root);

        AstModule mod = b.build_mutable();
        ASSERT_TRUE(Validator::validate(mod, *schema).ok());
        auto res = bind_locals(mod, *schema);
        ASSERT_FALSE(res.ok());
        ASSERT_TRUE(has_error(res.diagnostics, ErrorCode::DomainValidationFailed));
    }
}

TEST(normalize_in_sets_empty_and_rhs_only_edge_cases) {
    auto schema = make_core_schema();
    const OpId op_str = op_of(*schema, "core.literal.str");
    const OpId op_list = op_of(*schema, "core.literal.list");
    const OpId op_in = op_of(*schema, "core.cmp.in");

    // Empty set attribute stays empty without crashing
    {
        AstBuilder b;
        NodeId lhs = b.node(op_str, NodeCategory::Expr).attr("value", Value::from_string("a")).build();
        NodeId in_empty = b.node(op_in, NodeCategory::Expr)
                              .child(lhs)
                              .attr("set", Value::from_list(ValueListEntries{}))
                              .build();
        b.add_root(in_empty);
        AstModule mod = b.build_mutable();
        auto res = normalize_in_sets(mod, *schema);
        ASSERT_TRUE(res.ok());
        NodeView nv(&res.value(), res.value().roots[0]);
        const ValueList& list = nv.find_attr("set")->value.as_list();
        ASSERT_TRUE(list != nullptr);
        ASSERT_EQ(list->size(), 0u);
    }

    // rhs-only core.cmp.in (no set attr) passes through untouched
    {
        AstBuilder b;
        NodeId lhs = b.node(op_str, NodeCategory::Expr).attr("value", Value::from_string("a")).build();
        NodeId rhs = b.node(op_list, NodeCategory::Expr)
                         .attr("value", Value::from_list({Value::from_string("z"), Value::from_string("a")}))
                         .build();
        NodeId in_rhs = b.node(op_in, NodeCategory::Expr).child(lhs).child(rhs).build();
        b.add_root(in_rhs);
        AstModule mod = b.build_mutable();
        auto res = normalize_in_sets(mod, *schema);
        ASSERT_TRUE(res.ok());
        NodeView nv(&res.value(), res.value().roots[0]);
        ASSERT_EQ(nv.op(), op_in);
        ASSERT_TRUE(nv.find_attr("set") == nullptr);
        ASSERT_EQ(nv.children().size(), 2u);
    }
}
