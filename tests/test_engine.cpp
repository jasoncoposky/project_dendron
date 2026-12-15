#include "dendron/ast.hpp"
#include "dendron/dialects.hpp"
#include "dendron/engine.hpp"
#include "dendron/pass.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/validator.hpp"
#include "dendron/value.hpp"
#include "test_main.hpp"

#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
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

std::shared_ptr<const AstModule> compile_module(const AstModule& input,
                                                const Schema& schema,
                                                bool normalize_sets = false) {
    PassManager pm;
    if (normalize_sets) {
        pm.add_transform(&normalize_in_sets);
    }
    pm.enable_bind_locals(true);
    auto res = pm.run(input, schema);
    assert(res.ok());
    return res.value();
}

}  // namespace

TEST(core_literals_and_zero_copy_views) {
    auto schema = make_core_schema();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);

    AstBuilder b;
    NodeId n_null = b.node(op_of(*schema, "core.literal.null"), NodeCategory::Expr).build();
    NodeId n_bool = b.node(op_of(*schema, "core.literal.bool"), NodeCategory::Expr)
                        .attr("value", Value::from_bool(true))
                        .build();
    NodeId n_i64 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr)
                       .attr("value", Value::from_i64(-42))
                       .build();
    NodeId n_f64 = b.node(op_of(*schema, "core.literal.f64"), NodeCategory::Expr)
                       .attr("value", Value::from_f64(3.25))
                       .build();
    NodeId n_str = b.node(op_of(*schema, "core.literal.str"), NodeCategory::Expr)
                       .attr("value", Value::from_string("hello dendron"))
                       .build();
    const std::vector<uint8_t> raw_bytes{0xDE, 0xAD, 0xBE, 0xEF};
    NodeId n_bytes = b.node(op_of(*schema, "core.literal.bytes"), NodeCategory::Expr)
                         .attr("value", Value::from_bytes(raw_bytes))
                         .build();
    NodeId n_list = b.node(op_of(*schema, "core.literal.list"), NodeCategory::Expr)
                        .attr("value", Value::from_list({Value::from_i64(1), Value::from_i64(2)}))
                        .build();
    NodeId n_map = b.node(op_of(*schema, "core.literal.map"), NodeCategory::Expr)
                       .attr("value", Value::from_map({{"k", Value::from_i64(99)}}))
                       .build();

    auto mod = b.finish();
    EvalFrame frame;
    HostContext host;

    auto r_null = engine.eval(*mod, n_null, frame, host);
    ASSERT_TRUE(r_null.ok());
    ASSERT_TRUE(r_null.value.is_null());

    auto r_bool = engine.eval(*mod, n_bool, frame, host);
    ASSERT_TRUE(r_bool.ok());
    ASSERT_EQ(r_bool.value.as_bool(), true);

    auto r_i64 = engine.eval(*mod, n_i64, frame, host);
    ASSERT_TRUE(r_i64.ok());
    ASSERT_EQ(r_i64.value.as_i64(), -42);

    auto r_f64 = engine.eval(*mod, n_f64, frame, host);
    ASSERT_TRUE(r_f64.ok());
    ASSERT_EQ(r_f64.value.as_f64(), 3.25);

    auto r_str = engine.eval(*mod, n_str, frame, host);
    ASSERT_TRUE(r_str.ok());
    ASSERT_TRUE(std::holds_alternative<std::string_view>(r_str.value.storage()));
    ASSERT_EQ(r_str.value.as_string_view(), "hello dendron");

    auto r_bytes = engine.eval(*mod, n_bytes, frame, host);
    ASSERT_TRUE(r_bytes.ok());
    ASSERT_TRUE(std::holds_alternative<BytesView>(r_bytes.value.storage()));
    ASSERT_EQ(r_bytes.value.as_bytes_view().size, 4u);
    ASSERT_EQ(r_bytes.value.as_bytes_view().data[0], 0xDE);

    auto r_list = engine.eval(*mod, n_list, frame, host);
    ASSERT_TRUE(r_list.ok());
    ASSERT_EQ(r_list.value.as_list()->size(), 2u);
    ASSERT_EQ((*r_list.value.as_list())[1].as_i64(), 2);

    auto r_map = engine.eval(*mod, n_map, frame, host);
    ASSERT_TRUE(r_map.ok());
    ASSERT_TRUE(r_map.value.map_get("k") != nullptr);
    ASSERT_EQ(r_map.value.map_get("k")->as_i64(), 99);
}

TEST(core_logic_and_short_circuit) {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto hd = reg.dialect("test", 1);
    hd.op("test.probe", NodeCategory::Expr)
        .attr("ret", kTypeBool, true)
        .returns(kTypeBool);
    auto schema_res = reg.freeze();
    ASSERT_TRUE(schema_res.ok());
    const Schema& schema = *schema_res.value();

    ExecutionEngine engine(schema);
    register_core_handlers(engine, schema);

    struct ProbeState {
        int calls = 0;
    };

    engine.bind_expr(op_of(schema, "test.probe"), [](ExecContext& ctx, NodeView node) -> Value {
        auto* st = ctx.host().get<ProbeState>(0);
        if (st != nullptr) {
            ++st->calls;
        }
        return node.find_attr("ret")->value;
    });

    const OpId op_all = op_of(schema, "core.logic.all_of");
    const OpId op_any = op_of(schema, "core.logic.any_of");
    const OpId op_not = op_of(schema, "core.logic.not");
    const OpId op_probe = op_of(schema, "test.probe");

    AstBuilder b;
    NodeId p_true = b.node(op_probe, NodeCategory::Expr).attr("ret", Value::from_bool(true)).build();
    NodeId p_false = b.node(op_probe, NodeCategory::Expr).attr("ret", Value::from_bool(false)).build();

    // all_of(false, true) must short-circuit after 1 call
    NodeId all_sc = b.node(op_all, NodeCategory::Expr).child(p_false).child(p_true).build();
    // all_of(true, true) evaluates both
    NodeId all_tt = b.node(op_all, NodeCategory::Expr).child(p_true).child(p_true).build();
    // any_of(true, false) must short-circuit after 1 call
    NodeId any_sc = b.node(op_any, NodeCategory::Expr).child(p_true).child(p_false).build();
    // any_of(false, false) evaluates both
    NodeId any_ff = b.node(op_any, NodeCategory::Expr).child(p_false).child(p_false).build();
    // not(true) -> false
    NodeId not_t = b.node(op_not, NodeCategory::Expr).child(p_true).build();

    auto mod = b.finish();
    EvalFrame frame;
    HostContext host;
    ProbeState state;
    host.set(0, &state);

    state.calls = 0;
    auto r1 = engine.eval(*mod, all_sc, frame, host);
    ASSERT_TRUE(r1.ok());
    ASSERT_EQ(r1.value.as_bool(), false);
    ASSERT_EQ(state.calls, 1);

    state.calls = 0;
    auto r2 = engine.eval(*mod, all_tt, frame, host);
    ASSERT_TRUE(r2.ok());
    ASSERT_EQ(r2.value.as_bool(), true);
    ASSERT_EQ(state.calls, 2);

    state.calls = 0;
    auto r3 = engine.eval(*mod, any_sc, frame, host);
    ASSERT_TRUE(r3.ok());
    ASSERT_EQ(r3.value.as_bool(), true);
    ASSERT_EQ(state.calls, 1);

    state.calls = 0;
    auto r4 = engine.eval(*mod, any_ff, frame, host);
    ASSERT_TRUE(r4.ok());
    ASSERT_EQ(r4.value.as_bool(), false);
    ASSERT_EQ(state.calls, 2);

    auto r5 = engine.eval(*mod, not_t, frame, host);
    ASSERT_TRUE(r5.ok());
    ASSERT_EQ(r5.value.as_bool(), false);
}

TEST(core_cmp_numeric_nan_in_prefix_between) {
    auto schema = make_core_schema();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);

    const OpId op_i64 = op_of(*schema, "core.literal.i64");
    const OpId op_f64 = op_of(*schema, "core.literal.f64");
    const OpId op_str = op_of(*schema, "core.literal.str");
    const OpId op_list = op_of(*schema, "core.literal.list");
    const OpId op_eq = op_of(*schema, "core.cmp.eq");
    const OpId op_neq = op_of(*schema, "core.cmp.neq");
    const OpId op_lt = op_of(*schema, "core.cmp.lt");
    const OpId op_lte = op_of(*schema, "core.cmp.lte");
    const OpId op_gt = op_of(*schema, "core.cmp.gt");
    const OpId op_gte = op_of(*schema, "core.cmp.gte");
    const OpId op_in = op_of(*schema, "core.cmp.in");
    const OpId op_prefix = op_of(*schema, "core.cmp.prefix");
    const OpId op_between = op_of(*schema, "core.cmp.between");

    const double qnan = std::numeric_limits<double>::quiet_NaN();

    AstBuilder b;
    NodeId i5 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(5)).build();
    NodeId f5 = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(5.0)).build();
    NodeId f55 = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(5.5)).build();
    NodeId fnan = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(qnan)).build();
    NodeId sa = b.node(op_str, NodeCategory::Expr).attr("value", Value::from_string("alpha")).build();
    NodeId sb = b.node(op_str, NodeCategory::Expr).attr("value", Value::from_string("beta")).build();
    NodeId sprefix = b.node(op_str, NodeCategory::Expr).attr("value", Value::from_string("alp")).build();

    // Mixed i64/f64
    NodeId eq_mixed = b.node(op_eq, NodeCategory::Expr).child(i5).child(f5).build();
    NodeId lt_mixed = b.node(op_lt, NodeCategory::Expr).child(i5).child(f55).build();
    NodeId gt_mixed = b.node(op_gt, NodeCategory::Expr).child(f55).child(i5).build();
    NodeId gte_mixed = b.node(op_gte, NodeCategory::Expr).child(i5).child(f5).build();

    // NaN IEEE-754 semantics
    NodeId nan_eq = b.node(op_eq, NodeCategory::Expr).child(fnan).child(fnan).build();
    NodeId nan_neq = b.node(op_neq, NodeCategory::Expr).child(fnan).child(fnan).build();
    NodeId nan_lt = b.node(op_lt, NodeCategory::Expr).child(fnan).child(f5).build();
    NodeId nan_lte = b.node(op_lte, NodeCategory::Expr).child(fnan).child(f5).build();
    NodeId nan_gt = b.node(op_gt, NodeCategory::Expr).child(fnan).child(f5).build();
    NodeId nan_gte = b.node(op_gte, NodeCategory::Expr).child(fnan).child(f5).build();

    // Strings & prefix
    NodeId str_lt = b.node(op_lt, NodeCategory::Expr).child(sa).child(sb).build();
    NodeId pref_ok = b.node(op_prefix, NodeCategory::Expr).child(sa).child(sprefix).build();
    NodeId pref_no = b.node(op_prefix, NodeCategory::Expr).child(sb).child(sprefix).build();

    // Between
    NodeId lo = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
    NodeId hi = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(10)).build();
    NodeId btw_ok = b.node(op_between, NodeCategory::Expr).child(f55).child(lo).child(hi).build();
    NodeId btw_nan = b.node(op_between, NodeCategory::Expr).child(fnan).child(lo).child(hi).build();

    // Dynamic RHS `in`
    NodeId dyn_list = b.node(op_list, NodeCategory::Expr)
                          .attr("value", Value::from_list({
                                             Value::from_string("gamma"),
                                             Value::from_string("alpha"),
                                         }))
                          .build();
    NodeId in_dyn_hit = b.node(op_in, NodeCategory::Expr).child(sa).child(dyn_list).build();
    NodeId in_dyn_miss = b.node(op_in, NodeCategory::Expr).child(sb).child(dyn_list).build();

    // Normalized static `set` with > 8 elements to exercise binary search path
    ValueListEntries big_set;
    for (int64_t i = 20; i >= 1; --i) {
        big_set.push_back(Value::from_i64(i * 2));  // 2, 4, ..., 40 (unsorted initially)
    }
    NodeId hit_val = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(26)).build();
    NodeId miss_val = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(25)).build();
    NodeId in_set_hit = b.node(op_in, NodeCategory::Expr)
                            .child(hit_val)
                            .attr("set", Value::from_list(big_set))
                            .build();
    NodeId in_set_miss = b.node(op_in, NodeCategory::Expr)
                             .child(miss_val)
                             .attr("set", Value::from_list(big_set))
                             .build();

    const NodeId roots[] = {
        eq_mixed, lt_mixed, gt_mixed, gte_mixed,
        nan_eq, nan_neq, nan_lt, nan_lte, nan_gt, nan_gte,
        str_lt, pref_ok, pref_no, btw_ok, btw_nan,
        in_dyn_hit, in_dyn_miss, in_set_hit, in_set_miss,
    };
    for (NodeId r : roots) {
        b.add_root(r);
    }

    AstModule raw = b.build_mutable();
    auto mod = compile_module(raw, *schema, /*normalize_sets=*/true);

    EvalFrame frame;
    HostContext host;

    const bool expected[] = {
        true, true, true, true,
        false, true, false, false, false, false,
        true, true, false, true, false,
        true, false, true, false,
    };
    ASSERT_EQ(mod->roots.size(), sizeof(expected) / sizeof(expected[0]));
    for (size_t i = 0; i < mod->roots.size(); ++i) {
        auto r = engine.eval(*mod, mod->roots[i], frame, host);
        ASSERT_TRUE(r.ok());
        ASSERT_EQ(r.value.as_bool(), expected[i]);
    }
}

TEST(core_arith_and_error_cases) {
    auto schema = make_core_schema();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);

    const OpId op_i64 = op_of(*schema, "core.literal.i64");
    const OpId op_f64 = op_of(*schema, "core.literal.f64");
    const OpId op_add = op_of(*schema, "core.arith.add");
    const OpId op_sub = op_of(*schema, "core.arith.sub");
    const OpId op_mul = op_of(*schema, "core.arith.mul");
    const OpId op_div = op_of(*schema, "core.arith.div");
    const OpId op_neg = op_of(*schema, "core.arith.neg");

    AstBuilder b;
    NodeId n10 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(10)).build();
    NodeId n3 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(3)).build();
    NodeId n0 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(0)).build();
    NodeId f2 = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(2.5)).build();
    NodeId f0 = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(0.0)).build();
    NodeId nmin = b.node(op_i64, NodeCategory::Expr)
                      .attr("value", Value::from_i64(std::numeric_limits<int64_t>::min()))
                      .build();
    NodeId nm1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(-1)).build();

    NodeId add_ii = b.node(op_add, NodeCategory::Expr).child(n10).child(n3).build();
    NodeId sub_ii = b.node(op_sub, NodeCategory::Expr).child(n10).child(n3).build();
    NodeId mul_if = b.node(op_mul, NodeCategory::Expr).child(n10).child(f2).build();
    NodeId div_ii = b.node(op_div, NodeCategory::Expr).child(n10).child(n3).build();
    NodeId neg_i = b.node(op_neg, NodeCategory::Expr).child(n10).build();
    NodeId neg_f = b.node(op_neg, NodeCategory::Expr).child(f2).build();

    NodeId div_zero_i = b.node(op_div, NodeCategory::Expr).child(n10).child(n0).build();
    NodeId div_zero_f = b.node(op_div, NodeCategory::Expr).child(f2).child(f0).build();
    NodeId div_min_m1 = b.node(op_div, NodeCategory::Expr).child(nmin).child(nm1).build();
    NodeId neg_min = b.node(op_neg, NodeCategory::Expr).child(nmin).build();

    auto mod = b.finish();
    EvalFrame frame;
    HostContext host;

    ASSERT_EQ(engine.eval(*mod, add_ii, frame, host).value.as_i64(), 13);
    ASSERT_EQ(engine.eval(*mod, sub_ii, frame, host).value.as_i64(), 7);
    ASSERT_EQ(engine.eval(*mod, mul_if, frame, host).value.as_f64(), 25.0);
    ASSERT_EQ(engine.eval(*mod, div_ii, frame, host).value.as_i64(), 3);
    ASSERT_EQ(engine.eval(*mod, neg_i, frame, host).value.as_i64(), -10);
    ASSERT_EQ(engine.eval(*mod, neg_f, frame, host).value.as_f64(), -2.5);

    auto e1 = engine.eval(*mod, div_zero_i, frame, host);
    ASSERT_FALSE(e1.ok());
    ASSERT_EQ(e1.signal, ExecSignal::Error);
    ASSERT_EQ(e1.error_node, div_zero_i);

    auto e2 = engine.eval(*mod, div_zero_f, frame, host);
    ASSERT_FALSE(e2.ok());
    ASSERT_EQ(e2.signal, ExecSignal::Error);

    auto e3 = engine.eval(*mod, div_min_m1, frame, host);
    ASSERT_FALSE(e3.ok());
    ASSERT_EQ(e3.signal, ExecSignal::Error);

    auto e4 = engine.eval(*mod, neg_min, frame, host);
    ASSERT_FALSE(e4.ok());
    ASSERT_EQ(e4.signal, ExecSignal::Error);
}

TEST(core_control_seq_if_let_var_for_each_break_return_halt) {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto td = reg.dialect("test", 1);
    td.op("test.push", NodeCategory::Stmt)
        .child("val", NodeCategory::Expr, kTypeInt64)
        .returns(kTypeStmt);
    auto schema_res = reg.freeze();
    ASSERT_TRUE(schema_res.ok());
    const Schema& schema = *schema_res.value();

    ExecutionEngine engine(schema);
    register_core_handlers(engine, schema);
    engine.bind_stmt(op_of(schema, "test.push"), [](ExecContext& ctx, NodeView node) -> ExecSignal {
        Value v = ctx.eval_expr(node.children()[0]);
        if (ctx.has_error()) return ExecSignal::Error;
        auto* log = ctx.host().get<std::vector<int64_t>>(0);
        if (log != nullptr) {
            log->push_back(v.as_i64());
        }
        return ExecSignal::Continue;
    });

    const OpId op_i64 = op_of(schema, "core.literal.i64");
    const OpId op_list = op_of(schema, "core.literal.list");
    const OpId op_eq = op_of(schema, "core.cmp.eq");
    const OpId op_add = op_of(schema, "core.arith.add");
    const OpId op_seq = op_of(schema, "core.control.seq");
    const OpId op_if = op_of(schema, "core.control.if");
    const OpId op_let = op_of(schema, "core.control.let");
    const OpId op_var = op_of(schema, "core.control.var");
    const OpId op_for = op_of(schema, "core.control.for_each");
    const OpId op_ret = op_of(schema, "core.control.return");
    const OpId op_brk = op_of(schema, "core.control.break");
    const OpId op_halt = op_of(schema, "core.control.halt");
    const OpId op_push = op_of(schema, "test.push");

    // Program 1:
    // seq {
    //   let base = 100
    //   for_each x in [1, 2, 3, 4] {
    //     if (x == 3) { break }
    //     test.push(base + x)
    //   }
    //   return base + 42
    // }
    {
        AstBuilder b;
        NodeId n100 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(100)).build();
        NodeId let_base = b.node(op_let, NodeCategory::Stmt)
                              .attr("name", Value::from_string("base"))
                              .child(n100)
                              .build();

        NodeId var_x1 = b.node(op_var, NodeCategory::Expr).attr("name", Value::from_string("x")).build();
        NodeId n3 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(3)).build();
        NodeId cmp3 = b.node(op_eq, NodeCategory::Expr).child(var_x1).child(n3).build();
        NodeId brk = b.node(op_brk, NodeCategory::Stmt).build();
        NodeId if_brk = b.node(op_if, NodeCategory::Stmt).child(cmp3).child(brk).build();

        NodeId var_base1 = b.node(op_var, NodeCategory::Expr).attr("name", Value::from_string("base")).build();
        NodeId var_x2 = b.node(op_var, NodeCategory::Expr).attr("name", Value::from_string("x")).build();
        NodeId sum = b.node(op_add, NodeCategory::Expr).child(var_base1).child(var_x2).build();
        NodeId push = b.node(op_push, NodeCategory::Stmt).child(sum).build();

        NodeId loop_body = b.node(op_seq, NodeCategory::Stmt).child(if_brk).child(push).build();
        NodeId items = b.node(op_list, NodeCategory::Expr)
                           .attr("value", Value::from_list({
                                              Value::from_i64(1),
                                              Value::from_i64(2),
                                              Value::from_i64(3),
                                              Value::from_i64(4),
                                          }))
                           .build();
        NodeId loop = b.node(op_for, NodeCategory::Stmt)
                          .attr("var", Value::from_string("x"))
                          .child(items)
                          .child(loop_body)
                          .build();

        NodeId var_base2 = b.node(op_var, NodeCategory::Expr).attr("name", Value::from_string("base")).build();
        NodeId n42 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(42)).build();
        NodeId ret_expr = b.node(op_add, NodeCategory::Expr).child(var_base2).child(n42).build();
        NodeId ret = b.node(op_ret, NodeCategory::Stmt).child(ret_expr).build();

        NodeId root = b.node(op_seq, NodeCategory::Stmt).child(let_base).child(loop).child(ret).build();
        b.add_root(root);

        auto mod = compile_module(b.build_mutable(), schema);
        EvalFrame frame;
        HostContext host;
        std::vector<int64_t> log;
        host.set(0, &log);

        auto res = engine.exec(mod, mod->roots[0], frame, host);
        ASSERT_TRUE(res.ok());
        ASSERT_EQ(res.signal, ExecSignal::Return);
        ASSERT_EQ(res.value.as_i64(), 142);
        ASSERT_EQ(log.size(), 2u);
        ASSERT_EQ(log[0], 101);
        ASSERT_EQ(log[1], 102);
    }

    // Program 2: halt stops seq immediately
    {
        AstBuilder b;
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId n2 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
        NodeId p1 = b.node(op_push, NodeCategory::Stmt).child(n1).build();
        NodeId h = b.node(op_halt, NodeCategory::Stmt).build();
        NodeId p2 = b.node(op_push, NodeCategory::Stmt).child(n2).build();
        NodeId root = b.node(op_seq, NodeCategory::Stmt).child(p1).child(h).child(p2).build();
        b.add_root(root);

        auto mod = compile_module(b.build_mutable(), schema);
        EvalFrame frame;
        HostContext host;
        std::vector<int64_t> log;
        host.set(0, &log);

        auto res = engine.exec(mod, mod->roots[0], frame, host);
        ASSERT_TRUE(res.ok());
        ASSERT_EQ(res.signal, ExecSignal::Halt);
        ASSERT_EQ(log.size(), 1u);
        ASSERT_EQ(log[0], 1);
    }
}

TEST(core_control_delay_materializes_borrowed_frame) {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto td = reg.dialect("test", 1);
    td.op("test.borrowed_str", NodeCategory::Expr).returns(kTypeString);
    auto schema_res = reg.freeze();
    ASSERT_TRUE(schema_res.ok());
    const Schema& schema = *schema_res.value();

    ExecutionEngine engine(schema);
    register_core_handlers(engine, schema);
    engine.bind_expr(op_of(schema, "test.borrowed_str"), [](ExecContext& ctx, NodeView /*node*/) -> Value {
        auto* buf = ctx.host().get<std::string>(0);
        return Value::from_string_view(std::string_view(*buf));
    });

    const OpId op_seq = op_of(schema, "core.control.seq");
    const OpId op_let = op_of(schema, "core.control.let");
    const OpId op_var = op_of(schema, "core.control.var");
    const OpId op_delay = op_of(schema, "core.control.delay");
    const OpId op_ret = op_of(schema, "core.control.return");
    const OpId op_borrowed = op_of(schema, "test.borrowed_str");

    // seq {
    //   let msg = test.borrowed_str()
    //   delay(250ms) {
    //     return msg
    //   }
    // }
    AstBuilder b;
    NodeId call_borrowed = b.node(op_borrowed, NodeCategory::Expr).build();
    NodeId let_msg = b.node(op_let, NodeCategory::Stmt)
                         .attr("name", Value::from_string("msg"))
                         .child(call_borrowed)
                         .build();
    NodeId var_msg = b.node(op_var, NodeCategory::Expr)
                         .attr("name", Value::from_string("msg"))
                         .build();
    NodeId ret_msg = b.node(op_ret, NodeCategory::Stmt).child(var_msg).build();
    NodeId delay_node = b.node(op_delay, NodeCategory::Stmt)
                            .attr("delay_ms", Value::from_i64(250))
                            .child(ret_msg)
                            .build();
    NodeId root = b.node(op_seq, NodeCategory::Stmt).child(let_msg).child(delay_node).build();
    b.add_root(root);

    auto mod = compile_module(b.build_mutable(), schema);

    struct CapturedSchedule {
        uint64_t delay_ms = 0;
        AsyncTask task;
        int count = 0;
    };
    CapturedSchedule captured;

    AsyncScheduler sched;
    sched.user_data = &captured;
    sched.schedule = [](void* ud, uint64_t delay_ms, AsyncTask task) {
        auto* cap = static_cast<CapturedSchedule*>(ud);
        cap->delay_ms = delay_ms;
        cap->task = std::move(task);
        ++cap->count;
    };

    std::string transient_buf = "ephemeral-request-payload";
    EvalFrame frame;
    HostContext host;
    host.set(0, &transient_buf);

    auto res = engine.exec(mod, mod->roots[0], frame, host, {}, &sched);
    ASSERT_TRUE(res.ok());
    ASSERT_EQ(res.signal, ExecSignal::Continue);
    ASSERT_EQ(captured.count, 1);
    ASSERT_EQ(captured.delay_ms, 250ULL);
    ASSERT_TRUE(captured.task.module == mod);

    // Mutate and overwrite the original borrowed buffer before resuming the async task!
    transient_buf.assign("CORRUPTED_BUFFER_DATA!!!!");
    frame.reset();
    host.clear();

    // Resume scheduled task with its materialized frame
    auto resumed = engine.exec(captured.task.module, captured.task.body, captured.task.frame, host);
    ASSERT_TRUE(resumed.ok());
    ASSERT_EQ(resumed.signal, ExecSignal::Return);
    ASSERT_EQ(resumed.value.as_string_view(), "ephemeral-request-payload");
}

TEST(exec_limits_and_error_codes) {
    auto schema = make_core_schema();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);

    const OpId op_i64 = op_of(*schema, "core.literal.i64");
    const OpId op_list = op_of(*schema, "core.literal.list");
    const OpId op_add = op_of(*schema, "core.arith.add");
    const OpId op_seq = op_of(*schema, "core.control.seq");
    const OpId op_for = op_of(*schema, "core.control.for_each");

    // 1. max_steps
    {
        AstBuilder b;
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId n2 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
        NodeId add = b.node(op_add, NodeCategory::Expr).child(n1).child(n2).build();
        auto mod = b.finish();

        EvalFrame frame;
        HostContext host;
        ExecLimits limits;
        limits.max_steps = 2;  // add + n1 + n2 requires 3 steps
        auto res = engine.eval(*mod, add, frame, host, limits);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.signal, ExecSignal::Error);
        ASSERT_EQ(res.error, ErrorCode::ExecStepLimitExceeded);
    }

    // 2. max_depth
    {
        AstBuilder b;
        NodeId cur = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        for (int i = 0; i < 6; ++i) {
            NodeId one = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
            cur = b.node(op_add, NodeCategory::Expr).child(cur).child(one).build();
        }
        auto mod = b.finish();

        EvalFrame frame;
        HostContext host;
        ExecLimits limits;
        limits.max_depth = 4;
        auto res = engine.eval(*mod, cur, frame, host, limits);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.signal, ExecSignal::Error);
        ASSERT_EQ(res.error, ErrorCode::DepthLimitExceeded);
    }

    // 3. max_loop_iterations
    {
        AstBuilder b;
        ValueListEntries elems;
        for (int64_t i = 0; i < 10; ++i) {
            elems.push_back(Value::from_i64(i));
        }
        NodeId items = b.node(op_list, NodeCategory::Expr).attr("value", Value::from_list(elems)).build();
        NodeId body = b.node(op_seq, NodeCategory::Stmt).build();
        NodeId loop = b.node(op_for, NodeCategory::Stmt)
                          .attr("var", Value::from_string("i"))
                          .child(items)
                          .child(body)
                          .build();
        b.add_root(loop);
        auto mod = compile_module(b.build_mutable(), *schema);

        EvalFrame frame;
        HostContext host;
        ExecLimits limits;
        limits.max_loop_iterations = 5;
        auto res = engine.exec(mod, mod->roots[0], frame, host, limits);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.signal, ExecSignal::Error);
        ASSERT_EQ(res.error, ErrorCode::ExecLoopLimitExceeded);
    }

    // 4. MissingHandler
    {
        ExecutionEngine empty_engine(*schema);
        AstBuilder b;
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        auto mod = b.finish();

        EvalFrame frame;
        HostContext host;
        auto res = empty_engine.eval(*mod, n1, frame, host);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.signal, ExecSignal::Error);
        ASSERT_EQ(res.error, ErrorCode::MissingHandler);
        ASSERT_EQ(res.error_node, n1);
    }

    // 5. InvalidNodeId
    {
        AstBuilder b;
        auto mod = b.finish();
        EvalFrame frame;
        HostContext host;
        auto res = engine.eval(*mod, 999, frame, host);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.error, ErrorCode::InvalidNodeId);
    }
}

TEST(eval_frame_overflow_slots_and_reset) {
    EvalFrame frame;
    frame.slot(0) = Value::from_i64(10);
    frame.slot(20) = Value::from_string_view("overflow");

    const EvalFrame& cframe = frame;
    ASSERT_EQ(cframe.slot(0).as_i64(), 10);
    ASSERT_EQ(cframe.slot(20).as_string_view(), "overflow");
    ASSERT_TRUE(cframe.slot(50).is_null());

    EvalFrame mat = frame.materialize();
    ASSERT_TRUE(std::holds_alternative<std::string>(mat.slot(20).storage()));
    ASSERT_EQ(mat.slot(20).as_string_view(), "overflow");

    frame.reset();
    ASSERT_TRUE(cframe.slot(0).is_null());
    ASSERT_TRUE(cframe.slot(20).is_null());
}

TEST(core_cmp_in_large_set_nan_and_mixed_numeric) {
    auto schema = make_core_schema();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);

    const OpId op_i64 = op_of(*schema, "core.literal.i64");
    const OpId op_f64 = op_of(*schema, "core.literal.f64");
    const OpId op_in = op_of(*schema, "core.cmp.in");
    const double qnan = std::numeric_limits<double>::quiet_NaN();

    // Large set (> 8 elements) containing i64s, f64s, and NaN
    ValueListEntries mixed_set;
    for (int64_t i = 1; i <= 10; ++i) {
        mixed_set.push_back(Value::from_i64(i * 10));  // 10, 20, ..., 100
    }
    mixed_set.push_back(Value::from_f64(25.0));
    mixed_set.push_back(Value::from_f64(3.5));
    mixed_set.push_back(Value::from_f64(qnan));

    AstBuilder b;
    NodeId lit_nan = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(qnan)).build();
    NodeId lit_i25 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(25)).build();
    NodeId lit_f30 = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(30.0)).build();
    NodeId lit_f30_5 = b.node(op_f64, NodeCategory::Expr).attr("value", Value::from_f64(30.5)).build();

    NodeId in_nan = b.node(op_in, NodeCategory::Expr)
                        .child(lit_nan)
                        .attr("set", Value::from_list(mixed_set))
                        .build();
    NodeId in_i25_hits_f25 = b.node(op_in, NodeCategory::Expr)
                                 .child(lit_i25)
                                 .attr("set", Value::from_list(mixed_set))
                                 .build();
    NodeId in_f30_hits_i30 = b.node(op_in, NodeCategory::Expr)
                                 .child(lit_f30)
                                 .attr("set", Value::from_list(mixed_set))
                                 .build();
    NodeId in_f30_5_miss = b.node(op_in, NodeCategory::Expr)
                               .child(lit_f30_5)
                               .attr("set", Value::from_list(mixed_set))
                               .build();

    b.add_root(in_nan);
    b.add_root(in_i25_hits_f25);
    b.add_root(in_f30_hits_i30);
    b.add_root(in_f30_5_miss);

    auto mod = compile_module(b.build_mutable(), *schema, /*normalize_sets=*/true);
    EvalFrame frame;
    HostContext host;

    // NaN in large set containing NaN -> false (IEEE-754)
    auto r0 = engine.eval(*mod, mod->roots[0], frame, host);
    ASSERT_TRUE(r0.ok());
    ASSERT_EQ(r0.value.as_bool(), false);

    // i64(25) matches f64(25.0) in large set -> true
    auto r1 = engine.eval(*mod, mod->roots[1], frame, host);
    ASSERT_TRUE(r1.ok());
    ASSERT_EQ(r1.value.as_bool(), true);

    // f64(30.0) matches i64(30) in large set -> true
    auto r2 = engine.eval(*mod, mod->roots[2], frame, host);
    ASSERT_TRUE(r2.ok());
    ASSERT_EQ(r2.value.as_bool(), true);

    // f64(30.5) misses -> false
    auto r3 = engine.eval(*mod, mod->roots[3], frame, host);
    ASSERT_TRUE(r3.ok());
    ASSERT_EQ(r3.value.as_bool(), false);
}

TEST(core_control_delay_with_raw_module_ref_fails) {
    auto schema = make_core_schema();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);

    const OpId op_seq = op_of(*schema, "core.control.seq");
    const OpId op_delay = op_of(*schema, "core.control.delay");

    AstBuilder b;
    NodeId body = b.node(op_seq, NodeCategory::Stmt).build();
    NodeId delay_node = b.node(op_delay, NodeCategory::Stmt)
                            .attr("delay_ms", Value::from_i64(10))
                            .child(body)
                            .build();
    b.add_root(delay_node);
    auto mod = compile_module(b.build_mutable(), *schema);

    int calls = 0;
    AsyncScheduler sched;
    sched.user_data = &calls;
    sched.schedule = [](void* ud, uint64_t, AsyncTask) {
        ++(*static_cast<int*>(ud));
    };

    EvalFrame frame;
    HostContext host;
    // Invoke via const AstModule& (not shared_ptr) -> module_shared() is null -> DomainValidationFailed
    auto res = engine.exec(*mod, mod->roots[0], frame, host, {}, &sched);
    ASSERT_FALSE(res.ok());
    ASSERT_EQ(res.signal, ExecSignal::Error);
    ASSERT_EQ(res.error, ErrorCode::DomainValidationFailed);
    ASSERT_EQ(calls, 0);
}

TEST(runtime_type_mismatch_via_any_locals) {
    auto schema = make_core_schema();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);

    const OpId op_i64 = op_of(*schema, "core.literal.i64");
    const OpId op_str = op_of(*schema, "core.literal.str");
    const OpId op_all = op_of(*schema, "core.logic.all_of");
    const OpId op_not = op_of(*schema, "core.logic.not");
    const OpId op_prefix = op_of(*schema, "core.cmp.prefix");
    const OpId op_in = op_of(*schema, "core.cmp.in");
    const OpId op_seq = op_of(*schema, "core.control.seq");
    const OpId op_if = op_of(*schema, "core.control.if");
    const OpId op_let = op_of(*schema, "core.control.let");
    const OpId op_var = op_of(*schema, "core.control.var");
    const OpId op_for = op_of(*schema, "core.control.for_each");
    const OpId op_ret = op_of(*schema, "core.control.return");

    // 1. int64 local passed as `if` condition -> TypeMismatch
    {
        AstBuilder b;
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId let_x = b.node(op_let, NodeCategory::Stmt).attr("name", Value::from_string("x")).child(n1).build();
        NodeId var_x = b.node(op_var, NodeCategory::Expr).attr("name", Value::from_string("x")).build();
        NodeId empty = b.node(op_seq, NodeCategory::Stmt).build();
        NodeId if_stmt = b.node(op_if, NodeCategory::Stmt).child(var_x).child(empty).build();
        NodeId root = b.node(op_seq, NodeCategory::Stmt).child(let_x).child(if_stmt).build();
        b.add_root(root);

        auto mod = compile_module(b.build_mutable(), *schema);
        EvalFrame frame;
        HostContext host;
        auto res = engine.exec(mod, mod->roots[0], frame, host);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.error, ErrorCode::TypeMismatch);
    }

    // 2. int64 local passed to `core.cmp.prefix` -> TypeMismatch
    {
        AstBuilder b;
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId let_x = b.node(op_let, NodeCategory::Stmt).attr("name", Value::from_string("x")).child(n1).build();
        NodeId var_x = b.node(op_var, NodeCategory::Expr).attr("name", Value::from_string("x")).build();
        NodeId pfx = b.node(op_str, NodeCategory::Expr).attr("value", Value::from_string("a")).build();
        NodeId cmp = b.node(op_prefix, NodeCategory::Expr).child(var_x).child(pfx).build();
        NodeId ret = b.node(op_ret, NodeCategory::Stmt).child(cmp).build();
        NodeId root = b.node(op_seq, NodeCategory::Stmt).child(let_x).child(ret).build();
        b.add_root(root);

        auto mod = compile_module(b.build_mutable(), *schema);
        EvalFrame frame;
        HostContext host;
        auto res = engine.exec(mod, mod->roots[0], frame, host);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.error, ErrorCode::TypeMismatch);
    }

    // 3. int64 local passed to `core.control.for_each` -> TypeMismatch
    {
        AstBuilder b;
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId let_x = b.node(op_let, NodeCategory::Stmt).attr("name", Value::from_string("x")).child(n1).build();
        NodeId var_x = b.node(op_var, NodeCategory::Expr).attr("name", Value::from_string("x")).build();
        NodeId body = b.node(op_seq, NodeCategory::Stmt).build();
        NodeId loop = b.node(op_for, NodeCategory::Stmt)
                          .attr("var", Value::from_string("it"))
                          .child(var_x)
                          .child(body)
                          .build();
        NodeId root = b.node(op_seq, NodeCategory::Stmt).child(let_x).child(loop).build();
        b.add_root(root);

        auto mod = compile_module(b.build_mutable(), *schema);
        EvalFrame frame;
        HostContext host;
        auto res = engine.exec(mod, mod->roots[0], frame, host);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.error, ErrorCode::TypeMismatch);
    }

    // 4. int64 local passed to `core.logic.all_of`, `core.logic.not`, and dynamic `core.cmp.in` RHS -> TypeMismatch
    {
        AstBuilder b;
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId let_x = b.node(op_let, NodeCategory::Stmt).attr("name", Value::from_string("x")).child(n1).build();
        NodeId var_x = b.node(op_var, NodeCategory::Expr).attr("name", Value::from_string("x")).build();
        NodeId all_expr = b.node(op_all, NodeCategory::Expr).child(var_x).build();
        NodeId ret = b.node(op_ret, NodeCategory::Stmt).child(all_expr).build();
        NodeId root = b.node(op_seq, NodeCategory::Stmt).child(let_x).child(ret).build();
        b.add_root(root);

        auto mod = compile_module(b.build_mutable(), *schema);
        EvalFrame frame;
        HostContext host;
        auto res = engine.exec(mod, mod->roots[0], frame, host);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.error, ErrorCode::TypeMismatch);
    }
    {
        AstBuilder b;
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId let_x = b.node(op_let, NodeCategory::Stmt).attr("name", Value::from_string("x")).child(n1).build();
        NodeId var_x = b.node(op_var, NodeCategory::Expr).attr("name", Value::from_string("x")).build();
        NodeId not_expr = b.node(op_not, NodeCategory::Expr).child(var_x).build();
        NodeId ret = b.node(op_ret, NodeCategory::Stmt).child(not_expr).build();
        NodeId root = b.node(op_seq, NodeCategory::Stmt).child(let_x).child(ret).build();
        b.add_root(root);

        auto mod = compile_module(b.build_mutable(), *schema);
        EvalFrame frame;
        HostContext host;
        auto res = engine.exec(mod, mod->roots[0], frame, host);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.error, ErrorCode::TypeMismatch);
    }
    {
        AstBuilder b;
        NodeId n1 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId let_x = b.node(op_let, NodeCategory::Stmt).attr("name", Value::from_string("x")).child(n1).build();
        NodeId var_x = b.node(op_var, NodeCategory::Expr).attr("name", Value::from_string("x")).build();
        NodeId in_expr = b.node(op_in, NodeCategory::Expr).child(n1).child(var_x).build();
        NodeId ret = b.node(op_ret, NodeCategory::Stmt).child(in_expr).build();
        NodeId root = b.node(op_seq, NodeCategory::Stmt).child(let_x).child(ret).build();
        b.add_root(root);

        auto mod = compile_module(b.build_mutable(), *schema);
        EvalFrame frame;
        HostContext host;
        auto res = engine.exec(mod, mod->roots[0], frame, host);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.error, ErrorCode::TypeMismatch);
    }
}
