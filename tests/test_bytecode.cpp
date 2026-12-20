#include "dendron/ast.hpp"
#include "dendron/bytecode.hpp"
#include "dendron/dialects.hpp"
#include "dendron/engine.hpp"
#include "dendron/pass.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/value.hpp"
#include "test_main.hpp"

#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <new>
#include <string>
#include <string_view>
#include <vector>

namespace {

std::atomic<bool> g_counting{false};
std::atomic<size_t> g_allocs{0};

}  // namespace

void* operator new(std::size_t size) {
    if (g_counting.load(std::memory_order_relaxed)) {
        g_allocs.fetch_add(1, std::memory_order_relaxed);
    }
    void* p = std::malloc(size == 0 ? 1 : size);
    if (!p) {
        std::abort();
    }
    return p;
}

void* operator new[](std::size_t size) {
    return ::operator new(size);
}

void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }

using namespace dendron;

namespace {

OpId op_of(const Schema& schema, std::string_view name) {
    auto id = schema.find_op(name);
    assert(id.has_value());
    return *id;
}

std::shared_ptr<const Schema> make_core_schema() {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto r = reg.freeze();
    assert(r.ok());
    return r.value();
}

std::shared_ptr<const AstModule> seal_module(AstBuilder& b, const Schema& schema,
                                             bool fold = false, bool norm_in = false) {
    PassManager pm;
    if (fold) pm.add_transform(&constant_fold);
    if (norm_in) pm.add_transform(&normalize_in_sets);
    pm.enable_bind_locals(true);
    auto res = pm.run(b.build_mutable(), schema);
    assert(res.ok());
    return res.value();
}

bool exec_results_equal(const ExecResult& a, const ExecResult& b) {
    if (a.signal != b.signal) return false;
    if (a.error != b.error) return false;
    if (a.ok()) {
        return a.value == b.value;
    }
    return true;
}

struct SideEffectHost {
    int calls = 0;
    std::vector<int64_t> log;
    int64_t break_at = -1;
};

Value handle_side_bool(ExecContext& ctx, NodeView node) {
    auto* h = ctx.host().get<SideEffectHost>(0);
    if (h) ++h->calls;
    const AttrEntry* a = node.find_attr("val");
    return Value::from_bool(a ? a->value.as_bool() : false);
}

Value handle_host_double(ExecContext& ctx, NodeView node) {
    auto ch = node.children();
    Value v = ctx.eval_expr(ch[0]);
    if (ctx.has_error()) return Value::null();
    return Value::from_i64(v.as_i64() * 2);
}

ExecSignal handle_host_record(ExecContext& ctx, NodeView node) {
    auto* h = ctx.host().get<SideEffectHost>(0);
    auto ch = node.children();
    Value v = ctx.eval_expr(ch[0]);
    if (ctx.has_error()) return ExecSignal::Error;
    if (h) {
        h->log.push_back(v.as_i64());
        if (h->break_at >= 0 && v.as_i64() == h->break_at) {
            return ExecSignal::Break;
        }
    }
    return ExecSignal::Continue;
}

ExecSignal handle_host_ret(ExecContext& ctx, NodeView) {
    ctx.set_return_value(Value::from_i64(777));
    return ExecSignal::Return;
}

ExecSignal handle_host_halt(ExecContext&, NodeView) {
    return ExecSignal::Halt;
}

struct MockReq {
    std::string_view country;
    std::string_view path;
};

constexpr uint32_t kHashField = djb2_hash("field");

Value handle_mock_req_str(ExecContext& ctx, NodeView node) {
    const auto* req = ctx.host().get<const MockReq>(0);
    if (!req) return Value::from_string_view({});
    const AttrEntry* a = node.find_attr_hashed(kHashField, "field");
    if (!a) return Value::from_string_view({});
    const std::string_view f = a->value.as_string_view();
    if (f == "country") return Value::from_string_view(req->country);
    if (f == "path") return Value::from_string_view(req->path);
    return Value::from_string_view({});
}

}  // namespace

TEST(bytecode_literals_parity) {
    auto schema = make_core_schema();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);

    AstBuilder b;
    NodeId n_null = b.node(op_of(*schema, "core.literal.null"), NodeCategory::Expr).build();
    NodeId n_bool = b.node(op_of(*schema, "core.literal.bool"), NodeCategory::Expr).attr("value", Value::from_bool(true)).build();
    NodeId n_i64 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(-42)).build();
    NodeId n_f64 = b.node(op_of(*schema, "core.literal.f64"), NodeCategory::Expr).attr("value", Value::from_f64(3.25)).build();
    NodeId n_str = b.node(op_of(*schema, "core.literal.str"), NodeCategory::Expr).attr("value", Value::from_string("hello")).build();
    NodeId n_bytes = b.node(op_of(*schema, "core.literal.bytes"), NodeCategory::Expr).attr("value", Value::from_bytes({1, 2, 3})).build();
    NodeId n_list = b.node(op_of(*schema, "core.literal.list"), NodeCategory::Expr).attr("value", Value::from_list({Value::from_i64(1), Value::from_i64(2)})).build();
    NodeId n_map = b.node(op_of(*schema, "core.literal.map"), NodeCategory::Expr).attr("value", Value::from_map({{"k", Value::from_i64(9)}})).build();

    NodeId roots[] = {n_null, n_bool, n_i64, n_f64, n_str, n_bytes, n_list, n_map};
    for (NodeId r : roots) b.add_root(r);
    auto mod = seal_module(b, *schema);

    EvalFrame f1, f2;
    HostContext host;
    for (size_t i = 0; i < mod->roots.size(); ++i) {
        NodeId r = mod->roots[i];
        auto prog_res = compile_bytecode(mod, r, *schema, engine);
        ASSERT_TRUE(prog_res.ok());
        ExecResult er = engine.eval(*mod, r, f1, host);
        ExecResult vr = BytecodeVM::run(*prog_res.value(), f2, host);
        ASSERT_TRUE(exec_results_equal(er, vr));
    }
}

TEST(bytecode_logic_short_circuit) {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto d = reg.dialect("test", 1);
    d.op("test.side_bool", NodeCategory::Expr).attr("val", kTypeBool, true).returns(kTypeBool);
    auto schema = reg.freeze().value();

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    engine.bind_expr(op_of(*schema, "test.side_bool"), &handle_side_bool);

    AstBuilder b;
    // all_of(true, false, true) -> false, only 2 calls!
    NodeId a1 = b.node(op_of(*schema, "test.side_bool"), NodeCategory::Expr).attr("val", Value::from_bool(true)).build();
    NodeId a2 = b.node(op_of(*schema, "test.side_bool"), NodeCategory::Expr).attr("val", Value::from_bool(false)).build();
    NodeId a3 = b.node(op_of(*schema, "test.side_bool"), NodeCategory::Expr).attr("val", Value::from_bool(true)).build();
    NodeId all_sc = b.node(op_of(*schema, "core.logic.all_of"), NodeCategory::Expr).child(a1).child(a2).child(a3).build();

    // any_of(false, true, false) -> true, only 2 calls!
    NodeId o1 = b.node(op_of(*schema, "test.side_bool"), NodeCategory::Expr).attr("val", Value::from_bool(false)).build();
    NodeId o2 = b.node(op_of(*schema, "test.side_bool"), NodeCategory::Expr).attr("val", Value::from_bool(true)).build();
    NodeId o3 = b.node(op_of(*schema, "test.side_bool"), NodeCategory::Expr).attr("val", Value::from_bool(false)).build();
    NodeId any_sc = b.node(op_of(*schema, "core.logic.any_of"), NodeCategory::Expr).child(o1).child(o2).child(o3).build();

    // not(all_sc) -> true, 2 calls
    NodeId not_all = b.node(op_of(*schema, "core.logic.not"), NodeCategory::Expr).child(all_sc).build();

    b.add_root(all_sc);
    b.add_root(any_sc);
    b.add_root(not_all);
    auto mod = seal_module(b, *schema);

    for (size_t i = 0; i < mod->roots.size(); ++i) {
        NodeId r = mod->roots[i];
        auto prog = compile_bytecode(mod, r, *schema, engine).value();

        SideEffectHost h1{}, h2{};
        HostContext hc1, hc2;
        hc1.set(0, &h1);
        hc2.set(0, &h2);
        EvalFrame f1, f2;

        ExecResult er = engine.eval(*mod, r, f1, hc1);
        ExecResult vr = BytecodeVM::run(*prog, f2, hc2);
        ASSERT_TRUE(exec_results_equal(er, vr));
        ASSERT_EQ(h1.calls, 2);
        ASSERT_EQ(h2.calls, 2);
    }
}

TEST(bytecode_cmp_nan_mixed_in_prefix_between) {
    auto schema = make_core_schema();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);

    const double nan = std::numeric_limits<double>::quiet_NaN();
    AstBuilder b;
    auto lit_i = [&](int64_t v) { return b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(v)).build(); };
    auto lit_f = [&](double v) { return b.node(op_of(*schema, "core.literal.f64"), NodeCategory::Expr).attr("value", Value::from_f64(v)).build(); };
    auto lit_s = [&](std::string_view s) { return b.node(op_of(*schema, "core.literal.str"), NodeCategory::Expr).attr("value", Value::from_string_view(s)).build(); };

    const char* cmp_ops[] = {
        "core.cmp.eq", "core.cmp.neq", "core.cmp.lt",
        "core.cmp.lte", "core.cmp.gt", "core.cmp.gte",
    };

    // NaN comparisons + mixed i64/f64 comparisons
    for (const char* cname : cmp_ops) {
        OpId cid = op_of(*schema, cname);
        b.add_root(b.node(cid, NodeCategory::Expr).child(lit_f(nan)).child(lit_f(nan)).build());
        b.add_root(b.node(cid, NodeCategory::Expr).child(lit_f(nan)).child(lit_i(5)).build());
        b.add_root(b.node(cid, NodeCategory::Expr).child(lit_i(5)).child(lit_f(5.0)).build());
        b.add_root(b.node(cid, NodeCategory::Expr).child(lit_i(5)).child(lit_f(5.5)).build());
        b.add_root(b.node(cid, NodeCategory::Expr).child(lit_s("abc")).child(lit_s("abd")).build());
    }

    // Large in set (>8 elements) with mixed i64/f64 and NaN probe
    ValueListEntries big_set;
    for (int i = 0; i < 16; ++i) {
        big_set.push_back(Value::from_i64(i * 10));
    }
    big_set.push_back(Value::from_f64(25.5));
    big_set.push_back(Value::from_f64(77.0));

    OpId op_in = op_of(*schema, "core.cmp.in");
    b.add_root(b.node(op_in, NodeCategory::Expr).child(lit_i(70)).attr("set", Value::from_list(big_set)).build());
    b.add_root(b.node(op_in, NodeCategory::Expr).child(lit_i(77)).attr("set", Value::from_list(big_set)).build());
    b.add_root(b.node(op_in, NodeCategory::Expr).child(lit_f(70.0)).attr("set", Value::from_list(big_set)).build());
    b.add_root(b.node(op_in, NodeCategory::Expr).child(lit_f(25.5)).attr("set", Value::from_list(big_set)).build());
    b.add_root(b.node(op_in, NodeCategory::Expr).child(lit_f(nan)).attr("set", Value::from_list(big_set)).build());
    b.add_root(b.node(op_in, NodeCategory::Expr).child(lit_i(999)).attr("set", Value::from_list(big_set)).build());

    // Dynamic in list (rhs child)
    NodeId dyn_list = b.node(op_of(*schema, "core.literal.list"), NodeCategory::Expr)
                          .attr("value", Value::from_list({Value::from_string("a"), Value::from_string("b")}))
                          .build();
    b.add_root(b.node(op_in, NodeCategory::Expr).child(lit_s("b")).child(dyn_list).build());
    b.add_root(b.node(op_in, NodeCategory::Expr).child(lit_s("z")).child(dyn_list).build());

    // Prefix & Between
    b.add_root(b.node(op_of(*schema, "core.cmp.prefix"), NodeCategory::Expr).child(lit_s("/api/v1/users")).child(lit_s("/api/v1/")).build());
    b.add_root(b.node(op_of(*schema, "core.cmp.prefix"), NodeCategory::Expr).child(lit_s("/web/home")).child(lit_s("/api/v1/")).build());
    b.add_root(b.node(op_of(*schema, "core.cmp.between"), NodeCategory::Expr).child(lit_i(50)).child(lit_i(10)).child(lit_i(100)).build());
    b.add_root(b.node(op_of(*schema, "core.cmp.between"), NodeCategory::Expr).child(lit_f(nan)).child(lit_i(10)).child(lit_i(100)).build());

    auto mod = seal_module(b, *schema, /*fold=*/false, /*norm_in=*/true);

    EvalFrame f1, f2;
    HostContext host;
    for (NodeId r : mod->roots) {
        auto prog = compile_bytecode(mod, r, *schema, engine).value();
        ExecResult er = engine.eval(*mod, r, f1, host);
        ExecResult vr = BytecodeVM::run(*prog, f2, host);
        ASSERT_TRUE(exec_results_equal(er, vr));
    }
}

TEST(bytecode_arith_and_overflow_errors) {
    auto schema = make_core_schema();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);

    AstBuilder b;
    auto lit_i = [&](int64_t v) { return b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(v)).build(); };
    auto lit_f = [&](double v) { return b.node(op_of(*schema, "core.literal.f64"), NodeCategory::Expr).attr("value", Value::from_f64(v)).build(); };

    const int64_t kMax = std::numeric_limits<int64_t>::max();
    const int64_t kMin = std::numeric_limits<int64_t>::min();

    // Valid ops
    b.add_root(b.node(op_of(*schema, "core.arith.add"), NodeCategory::Expr).child(lit_i(10)).child(lit_i(25)).build());
    b.add_root(b.node(op_of(*schema, "core.arith.sub"), NodeCategory::Expr).child(lit_i(10)).child(lit_f(2.5)).build());
    b.add_root(b.node(op_of(*schema, "core.arith.mul"), NodeCategory::Expr).child(lit_i(-6)).child(lit_i(7)).build());
    b.add_root(b.node(op_of(*schema, "core.arith.div"), NodeCategory::Expr).child(lit_i(20)).child(lit_i(3)).build());
    b.add_root(b.node(op_of(*schema, "core.arith.div"), NodeCategory::Expr).child(lit_i(20)).child(lit_f(4.0)).build());
    b.add_root(b.node(op_of(*schema, "core.arith.neg"), NodeCategory::Expr).child(lit_i(42)).build());
    b.add_root(b.node(op_of(*schema, "core.arith.neg"), NodeCategory::Expr).child(lit_f(-3.5)).build());

    // Overflow & div-by-zero errors
    b.add_root(b.node(op_of(*schema, "core.arith.add"), NodeCategory::Expr).child(lit_i(kMax)).child(lit_i(1)).build());
    b.add_root(b.node(op_of(*schema, "core.arith.sub"), NodeCategory::Expr).child(lit_i(kMin)).child(lit_i(1)).build());
    b.add_root(b.node(op_of(*schema, "core.arith.mul"), NodeCategory::Expr).child(lit_i(kMax)).child(lit_i(2)).build());
    b.add_root(b.node(op_of(*schema, "core.arith.div"), NodeCategory::Expr).child(lit_i(10)).child(lit_i(0)).build());
    b.add_root(b.node(op_of(*schema, "core.arith.div"), NodeCategory::Expr).child(lit_i(kMin)).child(lit_i(-1)).build());
    b.add_root(b.node(op_of(*schema, "core.arith.div"), NodeCategory::Expr).child(lit_f(10.0)).child(lit_f(0.0)).build());
    b.add_root(b.node(op_of(*schema, "core.arith.neg"), NodeCategory::Expr).child(lit_i(kMin)).build());

    auto mod = seal_module(b, *schema);
    EvalFrame f1, f2;
    HostContext host;
    for (NodeId r : mod->roots) {
        auto prog = compile_bytecode(mod, r, *schema, engine).value();
        ExecResult er = engine.eval(*mod, r, f1, host);
        ExecResult vr = BytecodeVM::run(*prog, f2, host);
        ASSERT_TRUE(exec_results_equal(er, vr));
    }
}

TEST(bytecode_control_flow_loops_break_return_halt) {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto d = reg.dialect("looptest", 1);
    d.op("looptest.record", NodeCategory::Stmt).child("x", NodeCategory::Expr, kTypeInt64).returns(kTypeStmt);
    auto schema = reg.freeze().value();

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    engine.bind_stmt(op_of(*schema, "looptest.record"), &handle_host_record);

    AstBuilder b;
    auto lit_i = [&](int64_t v) { return b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(v)).build(); };
    auto var = [&](std::string_view n) { return b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view(n)).build(); };

    // Program 1: for x in [1..10]: if x == 6: break; record(x); return 99
    ValueListEntries items;
    for (int i = 1; i <= 10; ++i) items.push_back(Value::from_i64(i));
    NodeId lit_list = b.node(op_of(*schema, "core.literal.list"), NodeCategory::Expr).attr("value", Value::from_list(items)).build();

    NodeId eq6 = b.node(op_of(*schema, "core.cmp.eq"), NodeCategory::Expr).child(var("x")).child(lit_i(6)).build();
    NodeId brk = b.node(op_of(*schema, "core.control.break"), NodeCategory::Stmt).build();
    NodeId if_brk = b.node(op_of(*schema, "core.control.if"), NodeCategory::Stmt).child(eq6).child(brk).build();
    NodeId rec = b.node(op_of(*schema, "looptest.record"), NodeCategory::Stmt).child(var("x")).build();
    NodeId body = b.node(op_of(*schema, "core.control.seq"), NodeCategory::Stmt).child(if_brk).child(rec).build();
    NodeId loop = b.node(op_of(*schema, "core.control.for_each"), NodeCategory::Stmt).attr("var", Value::from_string_view("x")).child(lit_list).child(body).build();
    NodeId ret99 = b.node(op_of(*schema, "core.control.return"), NodeCategory::Stmt).child(lit_i(99)).build();
    NodeId p1 = b.node(op_of(*schema, "core.control.seq"), NodeCategory::Stmt).child(loop).child(ret99).build();

    // Program 2: early return from inside for_each (if x == 4: return x)
    NodeId eq4 = b.node(op_of(*schema, "core.cmp.eq"), NodeCategory::Expr).child(var("x")).child(lit_i(4)).build();
    NodeId ret_x = b.node(op_of(*schema, "core.control.return"), NodeCategory::Stmt).child(var("x")).build();
    NodeId if_ret = b.node(op_of(*schema, "core.control.if"), NodeCategory::Stmt).child(eq4).child(ret_x).build();
    NodeId p2_early = b.node(op_of(*schema, "core.control.for_each"), NodeCategory::Stmt).attr("var", Value::from_string_view("x")).child(lit_list).child(if_ret).build();

    // Program 3: return (null)
    NodeId p3 = b.node(op_of(*schema, "core.control.return"), NodeCategory::Stmt).build();

    // Program 4: halt
    NodeId p4 = b.node(op_of(*schema, "core.control.halt"), NodeCategory::Stmt).build();

    // Program 5: fallthrough seq (Continue)
    NodeId p5 = b.node(op_of(*schema, "core.control.seq"), NodeCategory::Stmt)
                    .child(b.node(op_of(*schema, "core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("z")).child(lit_i(9)).build())
                    .build();

    b.add_root(p1);
    b.add_root(p2_early);
    b.add_root(p3);
    b.add_root(p4);
    b.add_root(p5);
    auto mod = seal_module(b, *schema);

    for (size_t i = 0; i < mod->roots.size(); ++i) {
        NodeId r = mod->roots[i];
        auto prog = compile_bytecode(mod, r, *schema, engine).value();
        SideEffectHost h1{}, h2{};
        HostContext hc1, hc2;
        hc1.set(0, &h1);
        hc2.set(0, &h2);
        EvalFrame f1, f2;
        ExecResult er = engine.exec(*mod, r, f1, hc1);
        ExecResult vr = BytecodeVM::run(*prog, f2, hc2);
        ASSERT_TRUE(exec_results_equal(er, vr));
        ASSERT_EQ(h1.log, h2.log);
        if (i == 0) {
            ASSERT_EQ(vr.signal, ExecSignal::Return);
            ASSERT_EQ(vr.value.as_i64(), 99);
            ASSERT_EQ(h2.log.size(), 5u);
            ASSERT_EQ(h2.log[4], 5);
        } else if (i == 1) {
            ASSERT_EQ(vr.signal, ExecSignal::Return);
            ASSERT_EQ(vr.value.as_i64(), 4);
        }
    }
}

TEST(bytecode_delay_and_async_materialization) {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto d = reg.dialect("test", 1);
    d.op("test.req_str", NodeCategory::Expr).attr("field", kTypeString, true).returns(kTypeString);
    auto schema = reg.freeze().value();

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    engine.bind_expr(op_of(*schema, "test.req_str"), &handle_mock_req_str);

    AstBuilder b;
    NodeId req_c = b.node(op_of(*schema, "test.req_str"), NodeCategory::Expr).attr("field", Value::from_string_view("country")).build();
    NodeId let_c = b.node(op_of(*schema, "core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("c")).child(req_c).build();
    NodeId var_c = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("c")).build();
    NodeId ret_c = b.node(op_of(*schema, "core.control.return"), NodeCategory::Stmt).child(var_c).build();
    NodeId delay_n = b.node(op_of(*schema, "core.control.delay"), NodeCategory::Stmt).attr("delay_ms", Value::from_i64(250)).child(ret_c).build();
    NodeId root = b.node(op_of(*schema, "core.control.seq"), NodeCategory::Stmt).child(let_c).child(delay_n).build();
    b.add_root(root);

    auto mod = seal_module(b, *schema);
    auto prog = compile_bytecode(mod, mod->roots[0], *schema, engine).value();

    struct Capture {
        uint64_t delay_ms = 0;
        std::vector<AsyncTask> tasks;
    } cap;

    AsyncScheduler sched{
        [](void* ud, uint64_t delay_ms, AsyncTask task) {
            auto* c = static_cast<Capture*>(ud);
            c->delay_ms = delay_ms;
            c->tasks.push_back(std::move(task));
        },
        &cap,
    };

    std::string mutable_buf = "JP";
    MockReq req{mutable_buf, "/x"};
    HostContext host;
    host.set(0, &req);
    EvalFrame frame;

    ExecResult vr = BytecodeVM::run(*prog, frame, host, {}, &sched);
    ASSERT_TRUE(vr.ok());
    ASSERT_EQ(vr.signal, ExecSignal::Continue);
    ASSERT_EQ(cap.delay_ms, 250u);
    ASSERT_EQ(cap.tasks.size(), 1u);

    // Mutate original backing buffer — materialized task frame must still hold "JP"!
    mutable_buf[0] = 'X';
    mutable_buf[1] = 'X';

    ExecResult resumed = engine.exec(cap.tasks[0].module, cap.tasks[0].body, cap.tasks[0].frame, host);
    ASSERT_TRUE(resumed.ok());
    ASSERT_EQ(resumed.signal, ExecSignal::Return);
    ASSERT_EQ(resumed.value.as_string_view(), "JP");
}

TEST(bytecode_custom_host_ops_and_missing_handler) {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto d = reg.dialect("custom", 1);
    d.op("custom.double", NodeCategory::Expr).child("x", NodeCategory::Expr, kTypeInt64).returns(kTypeInt64);
    d.op("custom.record", NodeCategory::Stmt).child("x", NodeCategory::Expr, kTypeInt64).returns(kTypeStmt);
    d.op("custom.ret", NodeCategory::Stmt).returns(kTypeStmt);
    d.op("custom.halt", NodeCategory::Stmt).returns(kTypeStmt);
    d.op("custom.unbound", NodeCategory::Expr).returns(kTypeInt64);
    auto schema = reg.freeze().value();

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    engine.bind_expr(op_of(*schema, "custom.double"), &handle_host_double);
    engine.bind_stmt(op_of(*schema, "custom.record"), &handle_host_record);
    engine.bind_stmt(op_of(*schema, "custom.ret"), &handle_host_ret);
    engine.bind_stmt(op_of(*schema, "custom.halt"), &handle_host_halt);

    AstBuilder b;
    ValueListEntries items{Value::from_i64(1), Value::from_i64(2), Value::from_i64(3), Value::from_i64(4)};
    NodeId lit_list = b.node(op_of(*schema, "core.literal.list"), NodeCategory::Expr).attr("value", Value::from_list(items)).build();
    NodeId var_x = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("x")).build();
    NodeId dbl_x = b.node(op_of(*schema, "custom.double"), NodeCategory::Expr).child(var_x).build();
    NodeId rec = b.node(op_of(*schema, "custom.record"), NodeCategory::Stmt).child(dbl_x).build();
    NodeId loop = b.node(op_of(*schema, "core.control.for_each"), NodeCategory::Stmt).attr("var", Value::from_string_view("x")).child(lit_list).child(rec).build();
    NodeId ret = b.node(op_of(*schema, "custom.ret"), NodeCategory::Stmt).build();
    NodeId p1 = b.node(op_of(*schema, "core.control.seq"), NodeCategory::Stmt).child(loop).child(ret).build();

    NodeId p_halt = b.node(op_of(*schema, "custom.halt"), NodeCategory::Stmt).build();
    NodeId p_unbound = b.node(op_of(*schema, "custom.unbound"), NodeCategory::Expr).build();

    b.add_root(p1);
    b.add_root(p_halt);
    b.add_root(p_unbound);
    auto mod = seal_module(b, *schema);

    // Missing handler must fail compile_bytecode cleanly
    auto missing_res = compile_bytecode(mod, mod->roots[2], *schema, engine);
    ASSERT_FALSE(missing_res.ok());
    ASSERT_EQ(missing_res.diagnostics()[0].code, ErrorCode::MissingHandler);

    // Custom host expr + stmt with Break inside loop + Return
    auto prog1 = compile_bytecode(mod, mod->roots[0], *schema, engine).value();
    SideEffectHost h1{}, h2{};
    h1.break_at = 4;  // breaks on x=2 (double=4)
    h2.break_at = 4;
    HostContext hc1, hc2;
    hc1.set(0, &h1);
    hc2.set(0, &h2);
    EvalFrame f1, f2;

    ExecResult er = engine.exec(*mod, mod->roots[0], f1, hc1);
    ExecResult vr = BytecodeVM::run(*prog1, f2, hc2);
    ASSERT_TRUE(exec_results_equal(er, vr));
    ASSERT_EQ(vr.signal, ExecSignal::Return);
    ASSERT_EQ(vr.value.as_i64(), 777);
    ASSERT_EQ(h1.log, h2.log);
    ASSERT_EQ(h2.log.size(), 2u);

    // Custom host Halt
    auto prog_halt = compile_bytecode(mod, mod->roots[1], *schema, engine).value();
    ExecResult erh = engine.exec(*mod, mod->roots[1], f1, hc1);
    ExecResult vrh = BytecodeVM::run(*prog_halt, f2, hc2);
    ASSERT_TRUE(exec_results_equal(erh, vrh));
    ASSERT_EQ(vrh.signal, ExecSignal::Halt);
}

TEST(bytecode_exec_limits) {
    auto schema = make_core_schema();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);

    ValueListEntries items;
    for (int i = 0; i < 100; ++i) items.push_back(Value::from_i64(i));

    AstBuilder b;
    NodeId lit_0 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(0)).build();
    NodeId let_s = b.node(op_of(*schema, "core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("s")).child(lit_0).build();
    NodeId lit_list = b.node(op_of(*schema, "core.literal.list"), NodeCategory::Expr).attr("value", Value::from_list(items)).build();
    NodeId var_s = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("s")).build();
    NodeId var_x = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("x")).build();
    NodeId add = b.node(op_of(*schema, "core.arith.add"), NodeCategory::Expr).child(var_s).child(var_x).build();
    NodeId rebind = b.node(op_of(*schema, "core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("s")).child(add).build();
    NodeId loop = b.node(op_of(*schema, "core.control.for_each"), NodeCategory::Stmt).attr("var", Value::from_string_view("x")).child(lit_list).child(rebind).build();
    NodeId root = b.node(op_of(*schema, "core.control.seq"), NodeCategory::Stmt).child(let_s).child(loop).build();
    b.add_root(root);

    auto mod = seal_module(b, *schema);
    auto prog = compile_bytecode(mod, mod->roots[0], *schema, engine).value();

    EvalFrame frame;
    HostContext host;

    ExecLimits step_lim;
    step_lim.max_steps = 20;
    ExecResult r_step = BytecodeVM::run(*prog, frame, host, step_lim);
    ASSERT_FALSE(r_step.ok());
    ASSERT_EQ(r_step.error, ErrorCode::ExecStepLimitExceeded);

    frame.reset();
    ExecLimits loop_lim;
    loop_lim.max_loop_iterations = 10;
    ExecResult r_loop = BytecodeVM::run(*prog, frame, host, loop_lim);
    ASSERT_FALSE(r_loop.ok());
    ASSERT_EQ(r_loop.error, ErrorCode::ExecLoopLimitExceeded);
}

TEST(bytecode_zero_allocations) {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto hd = reg.dialect("host", 1);
    hd.op("host.req_str", NodeCategory::Expr).attr("field", kTypeString, true).returns(kTypeString);
    auto schema = reg.freeze().value();

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    engine.bind_expr(op_of(*schema, "host.req_str"), &handle_mock_req_str);

    AstBuilder b;
    NodeId req_c = b.node(op_of(*schema, "host.req_str"), NodeCategory::Expr).attr("field", Value::from_string_view("country")).build();
    NodeId let_c = b.node(op_of(*schema, "core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("c")).child(req_c).build();
    NodeId req_p = b.node(op_of(*schema, "host.req_str"), NodeCategory::Expr).attr("field", Value::from_string_view("path")).build();
    NodeId let_p = b.node(op_of(*schema, "core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("p")).child(req_p).build();

    NodeId var_c = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("c")).build();
    Value countries = Value::from_list({
        Value::from_string("US"), Value::from_string("GB"), Value::from_string("DE"),
        Value::from_string("FR"), Value::from_string("JP"), Value::from_string("CA"),
        Value::from_string("AU"), Value::from_string("NL"), Value::from_string("SE"),
        Value::from_string("CH"),
    });
    NodeId in_c = b.node(op_of(*schema, "core.cmp.in"), NodeCategory::Expr).child(var_c).attr("set", countries).build();

    NodeId var_p = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("p")).build();
    NodeId lit_pfx = b.node(op_of(*schema, "core.literal.str"), NodeCategory::Expr).attr("value", Value::from_string_view("/api/v1/")).build();
    NodeId has_pfx = b.node(op_of(*schema, "core.cmp.prefix"), NodeCategory::Expr).child(var_p).child(lit_pfx).build();

    NodeId cond = b.node(op_of(*schema, "core.logic.all_of"), NodeCategory::Expr).child(in_c).child(has_pfx).build();
    NodeId ret_ok = b.node(op_of(*schema, "core.control.return"), NodeCategory::Stmt)
                        .child(b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(200)).build())
                        .build();
    NodeId ret_deny = b.node(op_of(*schema, "core.control.return"), NodeCategory::Stmt)
                          .child(b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(403)).build())
                          .build();
    NodeId if_n = b.node(op_of(*schema, "core.control.if"), NodeCategory::Stmt).child(cond).child(ret_ok).child(ret_deny).build();
    NodeId root = b.node(op_of(*schema, "core.control.seq"), NodeCategory::Stmt).child(let_c).child(let_p).child(if_n).build();
    b.add_root(root);

    auto mod = seal_module(b, *schema, /*fold=*/true, /*norm_in=*/true);
    auto prog = compile_bytecode(mod, mod->roots[0], *schema, engine).value();

    EvalFrame frame;
    HostContext host;
    const MockReq req_allow{"JP", "/api/v1/orders"};
    const MockReq req_deny{"ZZ", "/admin"};

    g_allocs.store(0, std::memory_order_relaxed);
    g_counting.store(true, std::memory_order_release);

    int allow_cnt = 0;
    int deny_cnt = 0;
    for (int i = 0; i < 1000; ++i) {
        const MockReq& req = (i & 1) == 0 ? req_allow : req_deny;
        frame.reset();
        host.set(0, &req);
        ExecResult res = BytecodeVM::run(*prog, frame, host);
        if (res.ok() && res.signal == ExecSignal::Return) {
            if (res.value.as_i64() == 200) ++allow_cnt;
            else if (res.value.as_i64() == 403) ++deny_cnt;
        }
    }

    g_counting.store(false, std::memory_order_release);
    ASSERT_EQ(g_allocs.load(std::memory_order_relaxed), 0u);
    ASSERT_EQ(allow_cnt, 500);
    ASSERT_EQ(deny_cnt, 500);
}

TEST(bytecode_logic_ite_short_circuit_and_parity) {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto hd = reg.dialect("host", 1);
    hd.op("host.flag", NodeCategory::Expr).returns(kTypeBool);
    hd.op("host.tick", NodeCategory::Expr).attr("tag", kTypeInt64, true).returns(kTypeInt64);
    auto schema = reg.freeze().value();

    struct IteState {
        bool flag{true};
        int then_calls{0};
        int else_calls{0};
    };

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    engine.bind_expr(op_of(*schema, "host.flag"), [](ExecContext& ctx, NodeView) -> Value {
        return Value::from_bool(ctx.host().get<IteState>(0)->flag);
    });
    engine.bind_expr(op_of(*schema, "host.tick"), [](ExecContext& ctx, NodeView n) -> Value {
        auto* st = ctx.host().get<IteState>(0);
        const int64_t tag = n.find_attr("tag")->value.as_i64();
        if (tag == 1) {
            ++st->then_calls;
            return Value::from_i64(100);
        }
        ++st->else_calls;
        return Value::from_i64(200);
    });

    AstBuilder b;
    NodeId cond = b.node(op_of(*schema, "host.flag"), NodeCategory::Expr).build();
    NodeId then_e = b.node(op_of(*schema, "host.tick"), NodeCategory::Expr).attr("tag", Value::from_i64(1)).build();
    NodeId else_e = b.node(op_of(*schema, "host.tick"), NodeCategory::Expr).attr("tag", Value::from_i64(2)).build();
    NodeId ite = b.node(op_of(*schema, "core.logic.ite"), NodeCategory::Expr)
                     .child(cond)
                     .child(then_e)
                     .child(else_e)
                     .build();
    NodeId ret = b.node(op_of(*schema, "core.control.return"), NodeCategory::Stmt).child(ite).build();
    b.add_root(ret);

    auto mod = seal_module(b, *schema);
    auto prog = compile_bytecode(mod, mod->roots[0], *schema, engine).value();

    // True branch: only then_e evaluated (both interpreter and BytecodeVM)
    for (bool use_vm : {false, true}) {
        IteState st{true, 0, 0};
        HostContext host;
        host.set(0, &st);
        EvalFrame frame;
        ExecResult r = use_vm ? BytecodeVM::run(*prog, frame, host)
                              : engine.exec(*mod, mod->roots[0], frame, host);
        ASSERT_TRUE(r.ok());
        ASSERT_EQ(r.signal, ExecSignal::Return);
        ASSERT_EQ(r.value.as_i64(), 100);
        ASSERT_EQ(st.then_calls, 1);
        ASSERT_EQ(st.else_calls, 0);
    }

    // False branch: only else_e evaluated (both interpreter and BytecodeVM)
    for (bool use_vm : {false, true}) {
        IteState st{false, 0, 0};
        HostContext host;
        host.set(0, &st);
        EvalFrame frame;
        ExecResult r = use_vm ? BytecodeVM::run(*prog, frame, host)
                              : engine.exec(*mod, mod->roots[0], frame, host);
        ASSERT_TRUE(r.ok());
        ASSERT_EQ(r.signal, ExecSignal::Return);
        ASSERT_EQ(r.value.as_i64(), 200);
        ASSERT_EQ(st.then_calls, 0);
        ASSERT_EQ(st.else_calls, 1);
    }
}
