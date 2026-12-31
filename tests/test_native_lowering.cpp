#include "dendron/ast.hpp"
#include "dendron/bytecode.hpp"
#include "dendron/dialects.hpp"
#include "dendron/engine.hpp"
#include "dendron/native.hpp"
#include "dendron/pass.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/value.hpp"
#include "test_main.hpp"

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <limits>
#include <new>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

std::atomic<bool> g_counting{false};
std::atomic<size_t> g_allocs{0};

} // namespace

void* operator new(std::size_t size) {
    if (g_counting.load(std::memory_order_relaxed)) {
        g_allocs.fetch_add(1, std::memory_order_relaxed);
    }
    void* p = std::malloc(size == 0 ? 1 : size);
    if (!p) std::abort();
    return p;
}

void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { ::operator delete(p); }
void operator delete[](void* p) noexcept { ::operator delete(p); }
void operator delete[](void* p, std::size_t) noexcept { ::operator delete(p); }

using namespace dendron;

namespace {

std::string make_temp_cache_dir(std::string_view tag) {
    const std::string p = "/tmp/dendron_native_test_" + std::string(tag) + "_" +
                          std::to_string(static_cast<long>(::getpid()));
    std::filesystem::remove_all(p);
    return p;
}

NativeCompilerOptions test_opts(const std::string& cache_dir, bool allow_fallback = false) {
    NativeCompilerOptions opts;
    opts.cache_dir = cache_dir;
    opts.opt_level = "O3";
    opts.cpu = "generic";
    opts.allow_vm_fallback = allow_fallback;
    opts.async_workers = 1;
    return opts;
}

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
    if (!res.ok()) {
        std::fprintf(stderr, "seal_module failed: %s\n",
                     res.diagnostics().empty() ? "unknown" : res.diagnostics()[0].message.c_str());
        std::abort();
    }
    return res.value();
}

bool values_equal_exact(const Value& a, const Value& b) {
    if (a.type_id() != b.type_id()) return false;
    if (a.type_id() == kTypeFloat64) {
        if (std::isnan(a.as_f64()) && std::isnan(b.as_f64())) return true;
        return a.as_f64() == b.as_f64();
    }
    return Value::compare(a, b) == 0;
}

void assert_parity(int& _dendron_failures,
                   NativeCompiler& comp,
                   const std::shared_ptr<const AstModule>& mod,
                   const Schema& schema,
                   const ExecutionEngine& engine,
                   HostContext& host,
                   ExecLimits limits = {},
                   const DialectTelosLowerer* dl = nullptr) {
    auto np_res = comp.compile(mod, mod->roots[0], schema, engine, dl);
    if (!np_res.ok()) {
        std::fprintf(stderr, "Native compile failed: %s\n",
                     np_res.diagnostics().empty() ? "unknown" : np_res.diagnostics()[0].message.c_str());
    }
    ASSERT_TRUE(np_res.ok());
    ASSERT_TRUE(np_res.value()->backend() == NativeBackend::NativeSo);

    auto bc_res = compile_bytecode(mod, mod->roots[0], schema, engine);
    ASSERT_TRUE(bc_res.ok());

    EvalFrame f_nat, f_vm, f_eng;
    const ExecResult r_nat = np_res.value()->run(f_nat, host, limits);
    const ExecResult r_vm = BytecodeVM::run(*bc_res.value(), f_vm, host, limits);
    const ExecResult r_eng = (mod->nodes[mod->roots[0]].category == NodeCategory::Expr)
                                 ? engine.eval(*mod, mod->roots[0], f_eng, host, limits)
                                 : engine.exec(*mod, mod->roots[0], f_eng, host, limits);

    ASSERT_EQ(static_cast<int>(r_nat.signal), static_cast<int>(r_vm.signal));
    ASSERT_EQ(static_cast<int>(r_nat.error), static_cast<int>(r_vm.error));
    ASSERT_TRUE(values_equal_exact(r_nat.value, r_vm.value));

    ASSERT_EQ(static_cast<int>(r_nat.signal), static_cast<int>(r_eng.signal));
    ASSERT_EQ(static_cast<int>(r_nat.error), static_cast<int>(r_eng.error));
    ASSERT_TRUE(values_equal_exact(r_nat.value, r_eng.value));
}

// ---- Host helpers for tests ----

struct CounterHost {
    int calls = 0;
    int64_t val = 0;
    std::string role;
    std::string path;
    bool allowed = false;
};

Value handle_counter_true(ExecContext& ctx, NodeView) {
    if (auto* h = ctx.host().get<CounterHost>(0)) ++h->calls;
    return Value::from_bool(true);
}

Value handle_counter_false(ExecContext& ctx, NodeView) {
    if (auto* h = ctx.host().get<CounterHost>(0)) ++h->calls;
    return Value::from_bool(false);
}

Value handle_host_i64(ExecContext& ctx, NodeView) {
    auto* h = ctx.host().get<CounterHost>(0);
    return Value::from_i64(h ? h->val : 0);
}

Value handle_host_role(ExecContext& ctx, NodeView) {
    auto* h = ctx.host().get<CounterHost>(0);
    return Value::from_string_view(h ? std::string_view(h->role) : std::string_view{});
}

Value handle_host_path(ExecContext& ctx, NodeView) {
    auto* h = ctx.host().get<CounterHost>(0);
    return Value::from_string_view(h ? std::string_view(h->path) : std::string_view{});
}

Value handle_host_add10(ExecContext& ctx, NodeView node) {
    const Value v = ctx.eval_expr(node.children()[0]);
    if (ctx.has_error() || v.type_id() != kTypeInt64) return Value::null();
    return Value::from_i64(v.as_i64() + 10);
}

ExecSignal handle_host_allow(ExecContext& ctx, NodeView) {
    if (auto* h = ctx.host().get<CounterHost>(0)) h->allowed = true;
    return ExecSignal::Halt;
}

ExecSignal handle_host_deny(ExecContext& ctx, NodeView) {
    if (auto* h = ctx.host().get<CounterHost>(0)) h->allowed = false;
    return ExecSignal::Halt;
}

Value handle_dyn_list(ExecContext&, NodeView) {
    ValueListEntries e;
    e.reserve(3);
    e.push_back(Value::from_i64(10));
    e.push_back(Value::from_i64(20));
    e.push_back(Value::from_i64(30));
    return Value::from_list(std::move(e));
}

} // namespace

// ----------------------------------------------------------------------------
// 1. Pure i64 arithmetic + overflow & div-by-zero parity
// ----------------------------------------------------------------------------
TEST(native_i64_arith_and_overflow_parity) {
    const std::string cache = make_temp_cache_dir("arith");
    NativeCompiler comp(test_opts(cache));
    auto schema = make_core_schema();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    HostContext host;

    // ((10 + 32) * 3 - 6) / 4 = 30, negated = -30
    {
        AstBuilder b;
        NodeId n10 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(10)).build();
        NodeId n32 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(32)).build();
        NodeId n3 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(3)).build();
        NodeId n6 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(6)).build();
        NodeId n4 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(4)).build();
        NodeId add = b.node(op_of(*schema, "core.arith.add"), NodeCategory::Expr).child(n10).child(n32).build();
        NodeId mul = b.node(op_of(*schema, "core.arith.mul"), NodeCategory::Expr).child(add).child(n3).build();
        NodeId sub = b.node(op_of(*schema, "core.arith.sub"), NodeCategory::Expr).child(mul).child(n6).build();
        NodeId div = b.node(op_of(*schema, "core.arith.div"), NodeCategory::Expr).child(sub).child(n4).build();
        NodeId neg = b.node(op_of(*schema, "core.arith.neg"), NodeCategory::Expr).child(div).build();
        b.add_root(neg);
        auto mod = seal_module(b, *schema);
        assert_parity(_dendron_failures, comp, mod, *schema, engine, host);
    }

    // Overflow: INT64_MAX + 1 -> Error(DomainValidationFailed)
    {
        AstBuilder b;
        NodeId mx = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr)
                        .attr("value", Value::from_i64(std::numeric_limits<int64_t>::max())).build();
        NodeId one = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(1)).build();
        NodeId add = b.node(op_of(*schema, "core.arith.add"), NodeCategory::Expr).child(mx).child(one).build();
        b.add_root(add);
        auto mod = seal_module(b, *schema);
        assert_parity(_dendron_failures, comp, mod, *schema, engine, host);
    }

    // Neg overflow: -INT64_MIN -> Error(DomainValidationFailed)
    {
        AstBuilder b;
        NodeId mn = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr)
                        .attr("value", Value::from_i64(std::numeric_limits<int64_t>::min())).build();
        NodeId neg = b.node(op_of(*schema, "core.arith.neg"), NodeCategory::Expr).child(mn).build();
        b.add_root(neg);
        auto mod = seal_module(b, *schema);
        assert_parity(_dendron_failures, comp, mod, *schema, engine, host);
    }

    // Div by zero -> Error(DomainValidationFailed)
    {
        AstBuilder b;
        NodeId a = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(42)).build();
        NodeId z = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(0)).build();
        NodeId d = b.node(op_of(*schema, "core.arith.div"), NodeCategory::Expr).child(a).child(z).build();
        b.add_root(d);
        auto mod = seal_module(b, *schema);
        assert_parity(_dendron_failures, comp, mod, *schema, engine, host);
    }

    std::filesystem::remove_all(cache);
}

// ----------------------------------------------------------------------------
// 2. Float64 promotion & IEEE-754 NaN comparison parity
// ----------------------------------------------------------------------------
TEST(native_f64_and_nan_parity) {
    const std::string cache = make_temp_cache_dir("f64");
    NativeCompiler comp(test_opts(cache));
    auto schema = make_core_schema();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    HostContext host;

    // 5 + 2.5 = 7.5
    {
        AstBuilder b;
        NodeId i5 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(5)).build();
        NodeId f25 = b.node(op_of(*schema, "core.literal.f64"), NodeCategory::Expr).attr("value", Value::from_f64(2.5)).build();
        NodeId add = b.node(op_of(*schema, "core.arith.add"), NodeCategory::Expr).child(i5).child(f25).build();
        b.add_root(add);
        auto mod = seal_module(b, *schema);
        assert_parity(_dendron_failures, comp, mod, *schema, engine, host);
    }

    // NaN != NaN is true, NaN == NaN is false
    {
        AstBuilder b;
        const double qnan = std::numeric_limits<double>::quiet_NaN();
        NodeId n1 = b.node(op_of(*schema, "core.literal.f64"), NodeCategory::Expr).attr("value", Value::from_f64(qnan)).build();
        NodeId n2 = b.node(op_of(*schema, "core.literal.f64"), NodeCategory::Expr).attr("value", Value::from_f64(qnan)).build();
        NodeId neq = b.node(op_of(*schema, "core.cmp.neq"), NodeCategory::Expr).child(n1).child(n2).build();
        b.add_root(neq);
        auto mod = seal_module(b, *schema);
        assert_parity(_dendron_failures, comp, mod, *schema, engine, host);
    }

    std::filesystem::remove_all(cache);
}

// ----------------------------------------------------------------------------
// 3. Short-circuit logic (all_of / any_of) skips RHS side effects
// ----------------------------------------------------------------------------
TEST(native_short_circuit_logic) {
    const std::string cache = make_temp_cache_dir("sc");
    NativeCompiler comp(test_opts(cache));

    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto d = reg.dialect("test.sc", 1);
    d.op("test.sc.true", NodeCategory::Expr).returns(kTypeBool);
    d.op("test.sc.false", NodeCategory::Expr).returns(kTypeBool);
    auto schema = reg.freeze().value();

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    engine.bind_expr(op_of(*schema, "test.sc.true"), &handle_counter_true);
    engine.bind_expr(op_of(*schema, "test.sc.false"), &handle_counter_false);

    // all_of(false, true) -> false, and calls == 1 (second child skipped!)
    AstBuilder b;
    NodeId c1 = b.node(op_of(*schema, "test.sc.false"), NodeCategory::Expr).build();
    NodeId c2 = b.node(op_of(*schema, "test.sc.true"), NodeCategory::Expr).build();
    NodeId root = b.node(op_of(*schema, "core.logic.all_of"), NodeCategory::Expr).child(c1).child(c2).build();
    b.add_root(root);
    auto mod = seal_module(b, *schema);

    auto np = comp.compile(mod, mod->roots[0], *schema, engine);
    ASSERT_TRUE(np.ok());
    ASSERT_TRUE(np.value()->backend() == NativeBackend::NativeSo);

    CounterHost ch;
    HostContext host;
    host.set(0, &ch);
    EvalFrame frame;
    auto res = np.value()->run(frame, host);
    ASSERT_TRUE(res.ok());
    ASSERT_EQ(res.value.as_bool(), false);
    ASSERT_EQ(ch.calls, 1);

    std::filesystem::remove_all(cache);
}

// ----------------------------------------------------------------------------
// 4. Unboxed constant for_each + dynamic for_each + break + loop limit
// ----------------------------------------------------------------------------
TEST(native_for_each_const_dynamic_break_and_limit) {
    const std::string cache = make_temp_cache_dir("loop");
    NativeCompiler comp(test_opts(cache));

    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto d = reg.dialect("test.loop", 1);
    d.op("test.loop.dyn_list", NodeCategory::Expr).returns(kTypeList);
    auto schema = reg.freeze().value();

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    engine.bind_expr(op_of(*schema, "test.loop.dyn_list"), &handle_dyn_list);
    HostContext host;

    // 4a. Constant homogeneous 64-element i64 sum (= 2080)
    {
        ValueListEntries items;
        for (int i = 0; i < 64; ++i) items.push_back(Value::from_i64(i + 1));

        AstBuilder b;
        NodeId lit_0 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(0)).build();
        NodeId let_sum = b.node(op_of(*schema, "core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("sum")).child(lit_0).build();
        NodeId lit_list = b.node(op_of(*schema, "core.literal.list"), NodeCategory::Expr).attr("value", Value::from_list(std::move(items))).build();
        NodeId var_sum = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("sum")).build();
        NodeId var_x = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("x")).build();
        NodeId add = b.node(op_of(*schema, "core.arith.add"), NodeCategory::Expr).child(var_sum).child(var_x).build();
        NodeId rebind = b.node(op_of(*schema, "core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("sum")).child(add).build();
        NodeId loop = b.node(op_of(*schema, "core.control.for_each"), NodeCategory::Stmt).attr("var", Value::from_string_view("x")).child(lit_list).child(rebind).build();
        NodeId var_ret = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("sum")).build();
        NodeId ret = b.node(op_of(*schema, "core.control.return"), NodeCategory::Stmt).child(var_ret).build();
        NodeId root = b.node(op_of(*schema, "core.control.seq"), NodeCategory::Stmt).child(let_sum).child(loop).child(ret).build();
        b.add_root(root);
        auto mod = seal_module(b, *schema);
        assert_parity(_dendron_failures, comp, mod, *schema, engine, host);

        // Enforce ExecLimits::max_loop_iterations = 10 -> ExecLoopLimitExceeded
        ExecLimits tight;
        tight.max_loop_iterations = 10;
        assert_parity(_dendron_failures, comp, mod, *schema, engine, host, tight);
    }

    // 4b. Dynamic list for_each with early break when x == 20 (sum = 10)
    {
        AstBuilder b;
        NodeId lit_0 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(0)).build();
        NodeId let_sum = b.node(op_of(*schema, "core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("sum")).child(lit_0).build();
        NodeId dlist = b.node(op_of(*schema, "test.loop.dyn_list"), NodeCategory::Expr).build();

        NodeId vx1 = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("x")).build();
        NodeId lit_20 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(20)).build();
        NodeId is_20 = b.node(op_of(*schema, "core.cmp.eq"), NodeCategory::Expr).child(vx1).child(lit_20).build();
        NodeId brk = b.node(op_of(*schema, "core.control.break"), NodeCategory::Stmt).build();
        NodeId if_brk = b.node(op_of(*schema, "core.control.if"), NodeCategory::Stmt).child(is_20).child(brk).build();

        NodeId vsum = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("sum")).build();
        NodeId vx2 = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("x")).build();
        NodeId add = b.node(op_of(*schema, "core.arith.add"), NodeCategory::Expr).child(vsum).child(vx2).build();
        NodeId rebind = b.node(op_of(*schema, "core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("sum")).child(add).build();
        NodeId body = b.node(op_of(*schema, "core.control.seq"), NodeCategory::Stmt).child(if_brk).child(rebind).build();

        NodeId loop = b.node(op_of(*schema, "core.control.for_each"), NodeCategory::Stmt).attr("var", Value::from_string_view("x")).child(dlist).child(body).build();
        NodeId vret = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("sum")).build();
        NodeId ret = b.node(op_of(*schema, "core.control.return"), NodeCategory::Stmt).child(vret).build();
        NodeId root = b.node(op_of(*schema, "core.control.seq"), NodeCategory::Stmt).child(let_sum).child(loop).child(ret).build();
        b.add_root(root);
        auto mod = seal_module(b, *schema);
        assert_parity(_dendron_failures, comp, mod, *schema, engine, host);
    }

    std::filesystem::remove_all(cache);
}

// ----------------------------------------------------------------------------
// 5. PEP host callbacks + string prefix/in_set + EvalFrame sync + DialectTelosLowerer
// ----------------------------------------------------------------------------
TEST(native_pep_host_evalframe_sync_and_dialect_lowerer) {
    const std::string cache = make_temp_cache_dir("pep");
    NativeCompiler comp(test_opts(cache));

    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto d = reg.dialect("test.pep", 1);
    d.op("test.pep.role", NodeCategory::Expr).returns(kTypeString);
    d.op("test.pep.path", NodeCategory::Expr).returns(kTypeString);
    d.op("test.pep.val", NodeCategory::Expr).returns(kTypeAny);
    d.op("test.pep.add10", NodeCategory::Expr).child("x", NodeCategory::Expr, kTypeInt64).returns(kTypeInt64);
    d.op("test.pep.magic42", NodeCategory::Expr).returns(kTypeInt64);
    d.op("test.pep.allow", NodeCategory::Stmt).returns(kTypeStmt);
    d.op("test.pep.deny", NodeCategory::Stmt).returns(kTypeStmt);
    auto schema = reg.freeze().value();

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    engine.bind_expr(op_of(*schema, "test.pep.role"), &handle_host_role);
    engine.bind_expr(op_of(*schema, "test.pep.path"), &handle_host_path);
    engine.bind_expr(op_of(*schema, "test.pep.val"), &handle_host_i64);
    engine.bind_expr(op_of(*schema, "test.pep.add10"), &handle_host_add10);
    engine.bind_expr(op_of(*schema, "test.pep.magic42"), [](ExecContext& ctx, NodeView) {
        if (auto* h = ctx.host().get<CounterHost>(0)) ++h->calls;
        return Value::from_i64(42);
    });
    engine.bind_stmt(op_of(*schema, "test.pep.allow"), &handle_host_allow);
    engine.bind_stmt(op_of(*schema, "test.pep.deny"), &handle_host_deny);

    // 5a. PEP policy with prefix + in_set + BoxedVal>=100 + allow/deny
    {
        ValueListEntries roles;
        roles.push_back(Value::from_string("admin"));
        roles.push_back(Value::from_string("researcher"));

        AstBuilder b;
        NodeId r = b.node(op_of(*schema, "test.pep.role"), NodeCategory::Expr).build();
        NodeId roles_lit = b.node(op_of(*schema, "core.literal.list"), NodeCategory::Expr)
                               .attr("value", Value::from_list(std::move(roles))).build();
        NodeId in_roles = b.node(op_of(*schema, "core.cmp.in"), NodeCategory::Expr)
                              .child(r).child(roles_lit).build();
        NodeId p = b.node(op_of(*schema, "test.pep.path"), NodeCategory::Expr).build();
        NodeId pfx_lit = b.node(op_of(*schema, "core.literal.str"), NodeCategory::Expr).attr("value", Value::from_string_view("/zone/")).build();
        NodeId pfx = b.node(op_of(*schema, "core.cmp.prefix"), NodeCategory::Expr).child(p).child(pfx_lit).build();
        NodeId v = b.node(op_of(*schema, "test.pep.val"), NodeCategory::Expr).build();
        NodeId l100 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(100)).build();
        NodeId gte = b.node(op_of(*schema, "core.cmp.gte"), NodeCategory::Expr).child(v).child(l100).build();
        NodeId cond = b.node(op_of(*schema, "core.logic.all_of"), NodeCategory::Expr).child(in_roles).child(pfx).child(gte).build();
        NodeId allow = b.node(op_of(*schema, "test.pep.allow"), NodeCategory::Stmt).build();
        NodeId deny = b.node(op_of(*schema, "test.pep.deny"), NodeCategory::Stmt).build();
        NodeId root = b.node(op_of(*schema, "core.control.if"), NodeCategory::Stmt).child(cond).child(allow).child(deny).build();
        b.add_root(root);
        auto mod = seal_module(b, *schema, false, true);

        CounterHost ch;
        ch.role = "researcher";
        ch.path = "/zone/genomics/a.bam";
        ch.val = 250;
        HostContext host;
        host.set(0, &ch);
        assert_parity(_dendron_failures, comp, mod, *schema, engine, host);
        ASSERT_TRUE(ch.allowed);

        // Zero-allocation check across 1,000 steady-state native runs!
        auto np = comp.compile(mod, mod->roots[0], *schema, engine).value();
        EvalFrame frame;
        g_allocs.store(0, std::memory_order_relaxed);
        g_counting.store(true, std::memory_order_relaxed);
        for (int i = 0; i < 1000; ++i) {
            frame.reset();
            ch.allowed = false;
            auto res = np->run(frame, host);
            ASSERT_TRUE(res.signal == ExecSignal::Halt && ch.allowed);
        }
        g_counting.store(false, std::memory_order_relaxed);
        ASSERT_EQ(g_allocs.load(std::memory_order_relaxed), 0u);
    }

    // 5b. EvalFrame sync: unboxed `let x = 32` passed as child to non-leaf host op `add10(x)` -> 42
    {
        AstBuilder b;
        NodeId l32 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(32)).build();
        NodeId let_x = b.node(op_of(*schema, "core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("x")).child(l32).build();
        NodeId vx = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("x")).build();
        NodeId add10 = b.node(op_of(*schema, "test.pep.add10"), NodeCategory::Expr).child(vx).build();
        NodeId ret = b.node(op_of(*schema, "core.control.return"), NodeCategory::Stmt).child(add10).build();
        NodeId root = b.node(op_of(*schema, "core.control.seq"), NodeCategory::Stmt).child(let_x).child(ret).build();
        b.add_root(root);
        auto mod = seal_module(b, *schema);
        HostContext host;
        assert_parity(_dendron_failures, comp, mod, *schema, engine, host);
    }

    // 5c. DialectTelosLowerer: intercept `test.pep.magic42` directly into inline (i64 42) with 0 host calls!
    {
        AstBuilder b;
        NodeId m = b.node(op_of(*schema, "test.pep.magic42"), NodeCategory::Expr).build();
        b.add_root(m);
        auto mod = seal_module(b, *schema);

        const OpId magic_op = op_of(*schema, "test.pep.magic42");
        DialectTelosLowerer dl;
        dl.lower_expr = [magic_op](TelosLowerContext& ctx, NodeView nv)
            -> std::optional<Result<LoweredValue>> {
            if (nv.op() != magic_op) return std::nullopt;
            const std::string v = ctx.fresh_var("mag");
            ctx.emit_line("(let " + v + " i64 (i64 42))");
            return Result<LoweredValue>::success(LoweredValue{NativeKind::I64, v, 0});
        };

        auto np = comp.compile(mod, mod->roots[0], *schema, engine, &dl);
        ASSERT_TRUE(np.ok());
        ASSERT_TRUE(np.value()->backend() == NativeBackend::NativeSo);

        CounterHost ch;
        HostContext host;
        host.set(0, &ch);
        EvalFrame frame;
        auto res = np.value()->run(frame, host);
        ASSERT_TRUE(res.ok());
        ASSERT_EQ(res.value.as_i64(), 42);
        ASSERT_EQ(ch.calls, 0); // Zero host callbacks invoked!
    }

    std::filesystem::remove_all(cache);
}

// ----------------------------------------------------------------------------
// 6. Disk cache hit, fallback vs fail-closed, and concurrent AsyncNativeHandle
// ----------------------------------------------------------------------------
TEST(native_cache_fallback_and_async_hotswap) {
    const std::string cache = make_temp_cache_dir("cache_async");
    auto schema = make_core_schema();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    HostContext host;

    AstBuilder b;
    NodeId a = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(20)).build();
    NodeId c = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(22)).build();
    NodeId add = b.node(op_of(*schema, "core.arith.add"), NodeCategory::Expr).child(a).child(c).build();
    b.add_root(add);
    auto mod = seal_module(b, *schema);

    // 6a. Cold compile populates disk cache
    {
        NativeCompiler c1(test_opts(cache, false));
        auto r1 = c1.compile(mod, mod->roots[0], *schema, engine);
        ASSERT_TRUE(r1.ok());
        ASSERT_TRUE(r1.value()->backend() == NativeBackend::NativeSo);
        ASSERT_TRUE(!r1.value()->cache_key().empty());
    }

    // 6b. Warm cache hit works even with nonexistent telos binary (0 subprocess spawns!)
    {
        NativeCompilerOptions warm_opts = test_opts(cache, false);
        warm_opts.telos_binary = "/nonexistent/telos_should_not_run";
        NativeCompiler c2(warm_opts);
        auto r2 = c2.compile(mod, mod->roots[0], *schema, engine);
        ASSERT_TRUE(r2.ok());
        ASSERT_TRUE(r2.value()->backend() == NativeBackend::NativeSo);
        EvalFrame f;
        auto er = r2.value()->run(f, host);
        ASSERT_TRUE(er.ok());
        ASSERT_EQ(er.value.as_i64(), 42);
    }

    // 6c. Missing telos binary on cold miss: allow_vm_fallback=true vs false
    {
        const std::string cold_cache = make_temp_cache_dir("cold_fail");
        NativeCompilerOptions fb_opts = test_opts(cold_cache, true);
        fb_opts.telos_binary = "/nonexistent/telos_missing";
        NativeCompiler c_fb(fb_opts);
        auto r_fb = c_fb.compile(mod, mod->roots[0], *schema, engine);
        ASSERT_TRUE(r_fb.ok());
        ASSERT_TRUE(r_fb.value()->backend() == NativeBackend::BytecodeFallback);
        ASSERT_TRUE(!r_fb.value()->fallback_reason().empty());
        EvalFrame f;
        ASSERT_EQ(r_fb.value()->run(f, host).value.as_i64(), 42);

        NativeCompilerOptions strict_opts = test_opts(cold_cache, false);
        strict_opts.telos_binary = "/nonexistent/telos_missing";
        NativeCompiler c_strict(strict_opts);
        auto r_strict = c_strict.compile(mod, mod->roots[0], *schema, engine);
        ASSERT_TRUE(!r_strict.ok());
        std::filesystem::remove_all(cold_cache);
    }

    // 6c-2. Unsupported op (core.control.delay): fallback=true -> BytecodeFallback, fallback=false -> error
    {
        AstBuilder bd;
        NodeId body = bd.node(op_of(*schema, "core.control.halt"), NodeCategory::Stmt).build();
        NodeId del = bd.node(op_of(*schema, "core.control.delay"), NodeCategory::Stmt)
                         .attr("delay_ms", Value::from_i64(10)).child(body).build();
        bd.add_root(del);
        auto dmod = seal_module(bd, *schema);
        NativeCompiler c_fb(test_opts(cache, true));
        auto r_fb = c_fb.compile(dmod, dmod->roots[0], *schema, engine);
        ASSERT_TRUE(r_fb.ok());
        ASSERT_TRUE(r_fb.value()->backend() == NativeBackend::BytecodeFallback);
        ASSERT_TRUE(!r_fb.value()->fallback_reason().empty());

        NativeCompiler c_strict(test_opts(cache, false));
        auto r_strict = c_strict.compile(dmod, dmod->roots[0], *schema, engine);
        ASSERT_TRUE(!r_strict.ok());
    }

    // 6d. AsyncNativeHandle: concurrent readers serve BytecodeVM then hot-swap atomically to NativeSo
    {
        const std::string async_cache = make_temp_cache_dir("async");
        NativeCompiler ca(test_opts(async_cache, true));
        auto hres = ca.compile_async(mod, mod->roots[0], *schema, engine);
        ASSERT_TRUE(hres.ok());
        auto handle = hres.value();

        std::atomic<bool> stop{false};
        std::atomic<uint64_t> total_ok{0};
        std::vector<std::thread> readers;
        for (int t = 0; t < 4; ++t) {
            readers.emplace_back([&]() {
                EvalFrame f;
                HostContext hc;
                while (!stop.load(std::memory_order_relaxed)) {
                    auto er = handle->run(f, hc);
                    if (er.ok() && er.value.as_i64() == 42) {
                        total_ok.fetch_add(1, std::memory_order_relaxed);
                    } else {
                        std::abort();
                    }
                }
            });
        }

        const bool became_native = handle->wait_for_native(std::chrono::seconds(20));
        ASSERT_TRUE(became_native);
        ASSERT_TRUE(handle->active_backend() == NativeBackend::NativeSo);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        stop.store(true, std::memory_order_relaxed);
        for (auto& th : readers) th.join();
        ASSERT_TRUE(total_ok.load() > 0);

        // 6e. Second compile_async on the same NativeCompiler hits the hot in-memory dlopen cache
        // synchronously (NativeSo ready immediately, even after the previous handle is dropped!).
        handle.reset();
        auto hres2 = ca.compile_async(mod, mod->roots[0], *schema, engine);
        ASSERT_TRUE(hres2.ok());
        ASSERT_TRUE(hres2.value()->is_native_ready());
        ASSERT_TRUE(hres2.value()->active_backend() == NativeBackend::NativeSo);
        EvalFrame f2;
        auto er2 = hres2.value()->run(f2, host);
        ASSERT_TRUE(er2.ok());
        ASSERT_EQ(er2.value.as_i64(), 42);

        std::filesystem::remove_all(async_cache);
    }

    std::filesystem::remove_all(cache);
}

// ----------------------------------------------------------------------------
// 7. IR v10 emission, G2-contracted callbacks, verify_telos_ir & explain_telos_ir
// ----------------------------------------------------------------------------
TEST(native_ir_v10_contracted_callbacks_verify_and_explain) {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto d = reg.dialect("test.g3", 1);
    d.op("test.g3.role", NodeCategory::Expr).returns(kTypeString);
    d.op("test.g3.add10", NodeCategory::Expr).child("x", NodeCategory::Expr, kTypeInt64).returns(kTypeInt64);
    d.op("test.g3.dyn_list", NodeCategory::Expr).returns(kTypeList);
    d.op("test.g3.allow", NodeCategory::Stmt).returns(kTypeStmt);
    auto schema = reg.freeze().value();

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    engine.bind_expr(op_of(*schema, "test.g3.role"), &handle_host_role);
    engine.bind_expr(op_of(*schema, "test.g3.add10"), &handle_host_add10);
    engine.bind_expr(op_of(*schema, "test.g3.dyn_list"), &handle_dyn_list);
    engine.bind_stmt(op_of(*schema, "test.g3.allow"), &handle_host_allow);

    auto check_ir_v10_verified_and_explained = [&](const std::string& label,
                                                 const std::shared_ptr<const AstModule>& mod,
                                                 std::string* out_ir = nullptr) {
        auto ir_res = lower_to_telos_ir(*mod, mod->roots[0], *schema, engine);
        ASSERT_TRUE(ir_res.ok());
        const std::string& ir = ir_res.value();

        // (a) Structural checks: IR v10, ABI ensures, contracted fn_ptr callbacks, entry ensures.
        ASSERT_TRUE(ir.find("(ir_version 10)") != std::string::npos);
        ASSERT_TRUE(ir.find("(ensures (eq (var result) (u32 3)))") != std::string::npos);
        ASSERT_TRUE(ir.find("(host_expr_cb (fn_ptr") != std::string::npos);
        ASSERT_TRUE(ir.find("(params (cb_ctx u64) (cb_idx i32) (cb_ofs i64) (cb_scratch (mut_slice u8)))") != std::string::npos);
        ASSERT_TRUE(ir.find("(lte (add (var cb_ofs) (i64 24)) (slice_len (var cb_scratch)))") != std::string::npos);
        ASSERT_TRUE(ir.find("(host_stmt_cb (fn_ptr") != std::string::npos);
        ASSERT_TRUE(ir.find("(params (cb_ctx u64) (cb_idx i32))") != std::string::npos);
        ASSERT_TRUE(ir.find("(value_op_cb (fn_ptr") != std::string::npos);
        ASSERT_TRUE(ir.find("(params (cb_ctx u64) (cb_op i32) (cb_a i64) (cb_b i64) (cb_out i64) (cb_scratch (mut_slice u8)))") != std::string::npos);
        ASSERT_TRUE(ir.find("(requires (gte (slice_len (var cb_scratch)) (i64 24)))") != std::string::npos);
        ASSERT_TRUE(ir.find("(ensures (gte (var result) (i32 0)) (lte (var result) (i32 4)))") != std::string::npos);

        // (b) verify_telos_ir succeeds with clean JSON containing "ok":true.
        const TelosCliResult vr = verify_telos_ir(ir);
        if (!vr.ok) {
            std::fprintf(stderr, "verify_telos_ir(%s) failed (exit=%d): err=%s\nout=%s\n",
                         label.c_str(), vr.exit_code, vr.error.c_str(), vr.output.c_str());
        }
        ASSERT_TRUE(vr.ok);
        ASSERT_TRUE(!vr.timed_out);
        ASSERT_EQ(vr.exit_code, 0);
        ASSERT_TRUE(vr.output.find("\"ok\":true") != std::string::npos);

        // (c) explain_telos_ir succeeds and reports 0 uncontracted callbacks for dendron_native_entry.
        const TelosCliResult er = explain_telos_ir(ir);
        if (!er.ok) {
            std::fprintf(stderr, "explain_telos_ir(%s) failed (exit=%d): err=%s\nout=%s\n",
                         label.c_str(), er.exit_code, er.error.c_str(), er.output.c_str());
        }
        ASSERT_TRUE(er.ok);
        ASSERT_TRUE(!er.timed_out);
        ASSERT_EQ(er.exit_code, 0);
        ASSERT_TRUE(er.output.find("\"ok\":true") != std::string::npos);
        const size_t entry_pos = er.output.find("\"fn_name\":\"dendron_native_entry\"");
        ASSERT_TRUE(entry_pos != std::string::npos);
        const size_t next_fn_pos = er.output.find("\"fn_name\":", entry_pos + 1);
        const std::string entry_slice = (next_fn_pos == std::string::npos)
                                            ? er.output.substr(entry_pos)
                                            : er.output.substr(entry_pos, next_fn_pos - entry_pos);
        ASSERT_TRUE(entry_slice.find("\"tcb_uncontracted_count\":0") != std::string::npos);
        ASSERT_TRUE(entry_slice.find("\"strength\":\"strong\"") != std::string::npos);
        if (out_ir) *out_ir = ir;
    };

    // Case 1: Scalar arithmetic program
    std::string scalar_ir;
    {
        AstBuilder b;
        NodeId a = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(19)).build();
        NodeId c = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(23)).build();
        NodeId add = b.node(op_of(*schema, "core.arith.add"), NodeCategory::Expr).child(a).child(c).build();
        b.add_root(add);
        auto mod = seal_module(b, *schema);
        check_ir_v10_verified_and_explained("scalar", mod, &scalar_ir);
    }

    // Case 2: for_each loop (constant scalar list)
    {
        ValueListEntries items;
        for (int i = 0; i < 8; ++i) items.push_back(Value::from_i64(i + 1));

        AstBuilder b;
        NodeId lit_0 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(0)).build();
        NodeId let_sum = b.node(op_of(*schema, "core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("sum")).child(lit_0).build();
        NodeId lit_list = b.node(op_of(*schema, "core.literal.list"), NodeCategory::Expr).attr("value", Value::from_list(std::move(items))).build();
        NodeId var_sum = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("sum")).build();
        NodeId var_x = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("x")).build();
        NodeId add = b.node(op_of(*schema, "core.arith.add"), NodeCategory::Expr).child(var_sum).child(var_x).build();
        NodeId rebind = b.node(op_of(*schema, "core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("sum")).child(add).build();
        NodeId loop = b.node(op_of(*schema, "core.control.for_each"), NodeCategory::Stmt).attr("var", Value::from_string_view("x")).child(lit_list).child(rebind).build();
        NodeId var_ret = b.node(op_of(*schema, "core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("sum")).build();
        NodeId ret = b.node(op_of(*schema, "core.control.return"), NodeCategory::Stmt).child(var_ret).build();
        NodeId root = b.node(op_of(*schema, "core.control.seq"), NodeCategory::Stmt).child(let_sum).child(loop).child(ret).build();
        b.add_root(root);
        auto mod = seal_module(b, *schema);
        check_ir_v10_verified_and_explained("for_each_const", mod);
    }

    // Case 3: Direct host_expr_cb invocation (unfused boxed host expr + child)
    {
        AstBuilder b;
        NodeId l32 = b.node(op_of(*schema, "core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(32)).build();
        NodeId add10 = b.node(op_of(*schema, "test.g3.add10"), NodeCategory::Expr).child(l32).build();
        b.add_root(add10);
        auto mod = seal_module(b, *schema);
        std::string ir;
        check_ir_v10_verified_and_explained("host_expr", mod, &ir);
        ASSERT_TRUE(ir.find("(call_indirect (var host_expr_cb)") != std::string::npos);
    }

    // Case 4: Host stmt callback (host_stmt_cb) + dynamic list loop containing host_stmt_cb
    {
        AstBuilder b;
        NodeId dlist = b.node(op_of(*schema, "test.g3.dyn_list"), NodeCategory::Expr).build();
        NodeId allow = b.node(op_of(*schema, "test.g3.allow"), NodeCategory::Stmt).build();
        NodeId loop = b.node(op_of(*schema, "core.control.for_each"), NodeCategory::Stmt)
                          .attr("var", Value::from_string_view("item"))
                          .child(dlist)
                          .child(allow)
                          .build();
        b.add_root(loop);
        auto mod = seal_module(b, *schema);
        std::string ir;
        check_ir_v10_verified_and_explained("host_stmt_in_loop", mod, &ir);
        ASSERT_TRUE(ir.find("(call_indirect (var host_stmt_cb)") != std::string::npos);
    }

    // (d) Negative test: corrupting fn:dendron_native_entry to return 99 violates ensures -> VC contract failure.
    {
        std::string bad_ir = scalar_ir;
        const size_t pos = bad_ir.rfind("(ret (i32 0))");
        ASSERT_TRUE(pos != std::string::npos);
        bad_ir.replace(pos, std::string("(ret (i32 0))").size(), "(ret (i32 99))");

        const TelosCliResult vr = verify_telos_ir(bad_ir);
        ASSERT_TRUE(!vr.ok);
        ASSERT_TRUE(!vr.timed_out);
        ASSERT_TRUE(vr.exit_code != 0);
        ASSERT_TRUE(vr.output.find("\"ok\":false") != std::string::npos);
        ASSERT_TRUE(vr.output.find("\"stage\":\"vc\"") != std::string::npos);
        ASSERT_TRUE(vr.output.find("\"code\":\"contract\"") != std::string::npos);
    }

    // (e) Negative test: nonexistent telos binary -> fail closed with exit 127 & non-empty error.
    {
        const TelosCliResult vr = verify_telos_ir(scalar_ir, "/nonexistent/dendron_missing_telos_bin");
        ASSERT_TRUE(!vr.ok);
        ASSERT_TRUE(!vr.timed_out);
        ASSERT_EQ(vr.exit_code, 127);
        ASSERT_TRUE(!vr.error.empty());
    }

    // (f) NativeCompiler forwarding methods use the compiler's resolved telos binary & timeout.
    {
        const std::string cache = make_temp_cache_dir("verify_fwd");
        NativeCompiler comp(test_opts(cache));
        const TelosCliResult vr = comp.verify_telos_ir(scalar_ir);
        ASSERT_TRUE(vr.ok);
        ASSERT_EQ(vr.exit_code, 0);
        ASSERT_TRUE(vr.output.find("\"ok\":true") != std::string::npos);

        const TelosCliResult er = comp.explain_telos_ir(scalar_ir);
        ASSERT_TRUE(er.ok);
        ASSERT_EQ(er.exit_code, 0);
        ASSERT_TRUE(er.output.find("\"tcb_uncontracted_count\":0") != std::string::npos);
        std::filesystem::remove_all(cache);
    }
}
