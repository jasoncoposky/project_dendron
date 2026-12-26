#include "dendron/ast.hpp"
#include "dendron/bytecode.hpp"
#include "dendron/codec_lite3.hpp"
#include "dendron/dialects.hpp"
#include "dendron/engine.hpp"
#include "dendron/lens_lite3.hpp"
#ifdef DENDRON_HAS_NATIVE
#include "dendron/native.hpp"
#endif
#include "dendron/synth.hpp"
#include "dendron/pass.hpp"
#include "dendron/schema.hpp"
#include "dendron/validator.hpp"

#include "buffer.hpp"
#include "json.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <string>
#include <string_view>
#include <vector>

namespace {

std::atomic<bool> g_count_allocs{false};
std::atomic<uint64_t> g_alloc_count{0};

} // namespace

void* operator new(std::size_t sz) {
    if (g_count_allocs.load(std::memory_order_relaxed)) {
        g_alloc_count.fetch_add(1, std::memory_order_relaxed);
    }
    void* p = std::malloc(sz == 0 ? 1 : sz);
    if (!p) std::abort();
    return p;
}

void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }

namespace {

using namespace dendron;
using Clock = std::chrono::steady_clock;

template <typename T>
inline void do_not_optimize(const T& val) {
    asm volatile("" : : "r,m"(val) : "memory");
}

struct PepHost {
    const lite3cpp::Buffer* req = nullptr;
    const lite3cpp::Buffer* principal = nullptr;
    bool allowed = false;
};

struct CandidateRow {
    std::string coll;
    std::string name;
    std::string tier;
    int64_t size = 0;
};

constexpr uint16_t kHostSlot = 0;
constexpr uint32_t kHashKey = djb2_hash("key");
constexpr uint32_t kHashName = djb2_hash("name");

Value handle_pep_req_str(ExecContext& ctx, NodeView node) {
    auto* host = ctx.host().get<PepHost>(kHostSlot);
    if (!host || !host->req) return Value::null();
    const AttrEntry* attr = node.find_attr_hashed(kHashKey, "key");
    if (!attr) return Value::null();
    const std::string_view key = attr->value.as_string_view();
    const lite3cpp::HashedKey hk(key);
    auto v = host->req->try_get_str(0, hk);
    return v ? Value::from_string_view(*v) : Value::null();
}

Value handle_pep_principal_str(ExecContext& ctx, NodeView node) {
    auto* host = ctx.host().get<PepHost>(kHostSlot);
    if (!host || !host->principal) return Value::null();
    const AttrEntry* attr = node.find_attr_hashed(kHashKey, "key");
    if (!attr) return Value::null();
    const std::string_view key = attr->value.as_string_view();
    const lite3cpp::HashedKey hk(key);
    auto v = host->principal->try_get_str(0, hk);
    return v ? Value::from_string_view(*v) : Value::null();
}

ExecSignal handle_pep_allow(ExecContext& ctx, NodeView) {
    if (auto* host = ctx.host().get<PepHost>(kHostSlot)) host->allowed = true;
    return ExecSignal::Halt;
}

ExecSignal handle_pep_deny(ExecContext& ctx, NodeView) {
    if (auto* host = ctx.host().get<PepHost>(kHostSlot)) host->allowed = false;
    return ExecSignal::Halt;
}

bool sql_like_match(std::string_view text, std::string_view pat) noexcept {
    size_t ti = 0, pi = 0, star_p = std::string_view::npos, star_t = 0;
    while (ti < text.size()) {
        if (pi < pat.size() && (pat[pi] == '_' || pat[pi] == text[ti])) {
            ++ti; ++pi;
        } else if (pi < pat.size() && pat[pi] == '%') {
            star_p = pi++;
            star_t = ti;
        } else if (star_p != std::string_view::npos) {
            pi = star_p + 1;
            ti = ++star_t;
        } else {
            return false;
        }
    }
    while (pi < pat.size() && pat[pi] == '%') ++pi;
    return pi == pat.size();
}

Value handle_gq_col(ExecContext& ctx, NodeView node) {
    auto* row = ctx.host().get<const CandidateRow>(kHostSlot);
    if (!row) return Value::null();
    const AttrEntry* attr = node.find_attr_hashed(kHashName, "name");
    if (!attr) return Value::null();
    const std::string_view col = attr->value.as_string_view();
    if (col == "coll") return Value::from_string_view(row->coll);
    if (col == "name") return Value::from_string_view(row->name);
    if (col == "tier") return Value::from_string_view(row->tier);
    if (col == "size") return Value::from_i64(row->size);
    return Value::null();
}

Value handle_gq_like(ExecContext& ctx, NodeView node) {
    auto ch = node.children();
    Value s = ctx.eval_expr(ch[0]);
    if (ctx.has_error()) return Value::null();
    Value p = ctx.eval_expr(ch[1]);
    if (ctx.has_error()) return Value::null();
    return Value::from_bool(sql_like_match(s.as_string_view(), p.as_string_view()));
}

void bench_pep_policy() {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto d = reg.dialect("lithos.pep", 1);
    d.op("lithos.pep.req_str", NodeCategory::Expr).attr("key", kTypeString, true).returns(kTypeString);
    d.op("lithos.pep.principal_str", NodeCategory::Expr).attr("key", kTypeString, true).returns(kTypeString);
    d.op("lithos.pep.allow", NodeCategory::Stmt).returns(kTypeStmt);
    d.op("lithos.pep.deny", NodeCategory::Stmt).returns(kTypeStmt);
    auto schema = reg.freeze().value();

    const auto op = [&](std::string_view name) { return *schema->find_op(name); };

    // Build 32-element allowed role set
    ValueListEntries roles;
    for (int i = 0; i < 32; ++i) {
        roles.push_back(Value::from_string("role_" + std::to_string(31 - i)));
    }

    AstBuilder b;
    NodeId req_path = b.node(op("lithos.pep.req_str"), NodeCategory::Expr).attr("key", Value::from_string_view("path")).build();
    NodeId let_path = b.node(op("core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("p")).child(req_path).build();

    NodeId var_p = b.node(op("core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("p")).build();
    NodeId lit_pfx = b.node(op("core.literal.str"), NodeCategory::Expr).attr("value", Value::from_string_view("/zone/projects/")).build();
    NodeId chk_pfx = b.node(op("core.cmp.prefix"), NodeCategory::Expr).child(var_p).child(lit_pfx).build();

    NodeId prin_role = b.node(op("lithos.pep.principal_str"), NodeCategory::Expr).attr("key", Value::from_string_view("role")).build();
    NodeId chk_role = b.node(op("core.cmp.in"), NodeCategory::Expr).attr("set", Value::from_list(std::move(roles))).child(prin_role).build();

    NodeId req_act = b.node(op("lithos.pep.req_str"), NodeCategory::Expr).attr("key", Value::from_string_view("action")).build();
    NodeId lit_open = b.node(op("core.literal.str"), NodeCategory::Expr).attr("value", Value::from_string_view("open")).build();
    NodeId chk_act = b.node(op("core.cmp.eq"), NodeCategory::Expr).child(req_act).child(lit_open).build();

    NodeId cond = b.node(op("core.logic.all_of"), NodeCategory::Expr).child(chk_act).child(chk_role).child(chk_pfx).build();
    NodeId n_allow = b.node(op("lithos.pep.allow"), NodeCategory::Stmt).build();
    NodeId n_deny = b.node(op("lithos.pep.deny"), NodeCategory::Stmt).build();
    NodeId n_if = b.node(op("core.control.if"), NodeCategory::Stmt).child(cond).child(n_allow).child(n_deny).build();
    NodeId root = b.node(op("core.control.seq"), NodeCategory::Stmt).child(let_path).child(n_if).build();
    b.add_root(root);

    PassManager pm;
    pm.add_transform(&constant_fold);
    pm.add_transform(&normalize_in_sets);
    pm.enable_bind_locals(true);
    auto mod = pm.run(b.build_mutable(), *schema).value();

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    engine.bind_expr(op("lithos.pep.req_str"), &handle_pep_req_str);
    engine.bind_expr(op("lithos.pep.principal_str"), &handle_pep_principal_str);
    engine.bind_stmt(op("lithos.pep.allow"), &handle_pep_allow);
    engine.bind_stmt(op("lithos.pep.deny"), &handle_pep_deny);

    lite3cpp::Buffer req_buf;
    req_buf.init_object();
    req_buf.set_str(0, lite3cpp::HashedKey("action"), "open");
    req_buf.set_str(0, lite3cpp::HashedKey("path"), "/zone/projects/genomics/sample.bam");

    lite3cpp::Buffer prin_buf;
    prin_buf.init_object();
    prin_buf.set_str(0, lite3cpp::HashedKey("role"), "role_17");

    PepHost pep_host{&req_buf, &prin_buf, false};
    HostContext host;
    host.set(kHostSlot, &pep_host);
    EvalFrame frame;

    // Warmup
    for (int i = 0; i < 10000; ++i) {
        frame.reset();
        pep_host.allowed = false;
        auto res = engine.exec(*mod, mod->roots[0], frame, host);
        do_not_optimize(res);
    }

    constexpr int kIters = 1'000'000;
    g_alloc_count.store(0, std::memory_order_relaxed);
    g_count_allocs.store(true, std::memory_order_relaxed);
    auto t0 = Clock::now();
    uint64_t allowed_cnt = 0;
    for (int i = 0; i < kIters; ++i) {
        frame.reset();
        pep_host.allowed = false;
        auto res = engine.exec(*mod, mod->roots[0], frame, host);
        allowed_cnt += (res.ok() && pep_host.allowed) ? 1u : 0u;
    }
    auto t1 = Clock::now();
    g_count_allocs.store(false, std::memory_order_relaxed);
    const uint64_t allocs = g_alloc_count.load(std::memory_order_relaxed);

    const double ns = std::chrono::duration<double, std::nano>(t1 - t0).count() / kIters;
    std::printf("[bench_pep_policy]       %7.1f ns/eval  (%6.2f M evals/s)  allocs=%llu  ok=%llu\n",
                ns, 1000.0 / ns, static_cast<unsigned long long>(allocs),
                static_cast<unsigned long long>(allowed_cnt));

    // BytecodeVM side-by-side
    auto prog_res = compile_bytecode(mod, mod->roots[0], *schema, engine);
    if (!prog_res.ok()) std::abort();
    const BytecodeProgram& prog = *prog_res.value();

    for (int i = 0; i < 10000; ++i) {
        frame.reset();
        pep_host.allowed = false;
        auto res = BytecodeVM::run(prog, frame, host);
        do_not_optimize(res);
    }

    g_alloc_count.store(0, std::memory_order_relaxed);
    g_count_allocs.store(true, std::memory_order_relaxed);
    t0 = Clock::now();
    uint64_t vm_allowed_cnt = 0;
    for (int i = 0; i < kIters; ++i) {
        frame.reset();
        pep_host.allowed = false;
        auto res = BytecodeVM::run(prog, frame, host);
        vm_allowed_cnt += (res.ok() && pep_host.allowed) ? 1u : 0u;
    }
    t1 = Clock::now();
    g_count_allocs.store(false, std::memory_order_relaxed);
    const uint64_t vm_allocs = g_alloc_count.load(std::memory_order_relaxed);
    if (vm_allocs != 0) {
        std::fprintf(stderr, "FATAL: bench_pep_policy_vm allocated %llu times!\n",
                     static_cast<unsigned long long>(vm_allocs));
        std::abort();
    }

    const double vm_ns = std::chrono::duration<double, std::nano>(t1 - t0).count() / kIters;
    std::printf("[bench_pep_policy_vm]    %7.1f ns/eval  (%6.2f M evals/s)  allocs=%llu  ok=%llu\n",
                vm_ns, 1000.0 / vm_ns, static_cast<unsigned long long>(vm_allocs),
                static_cast<unsigned long long>(vm_allowed_cnt));

#ifdef DENDRON_HAS_NATIVE
    NativeCompiler nat_comp;
    auto nat_res = nat_comp.compile(mod, mod->roots[0], *schema, engine);
    if (nat_res.ok() && nat_res.value()->backend() == NativeBackend::NativeSo) {
        const auto& np = *nat_res.value();
        for (int i = 0; i < 1000; ++i) {
            frame.reset();
            pep_host.allowed = false;
            auto r = np.run(frame, host);
            do_not_optimize(r);
        }
        g_alloc_count.store(0, std::memory_order_relaxed);
        g_count_allocs.store(true, std::memory_order_relaxed);
        t0 = Clock::now();
        uint64_t nat_allowed_cnt = 0;
        for (int i = 0; i < kIters; ++i) {
            frame.reset();
            pep_host.allowed = false;
            auto res = np.run(frame, host);
            nat_allowed_cnt += (res.ok() && pep_host.allowed) ? 1u : 0u;
        }
        t1 = Clock::now();
        g_count_allocs.store(false, std::memory_order_relaxed);
        const uint64_t nat_allocs = g_alloc_count.load(std::memory_order_relaxed);
        const double nat_ns = std::chrono::duration<double, std::nano>(t1 - t0).count() / kIters;
        std::printf("[bench_pep_policy_nat]   %7.1f ns/eval  (%6.2f M evals/s)  allocs=%llu  ok=%llu\n",
                    nat_ns, 1000.0 / nat_ns, static_cast<unsigned long long>(nat_allocs),
                    static_cast<unsigned long long>(nat_allowed_cnt));
    }
#endif
}

void bench_genquery_rows() {
    SchemaRegistry reg;
    register_core_literal(reg);
    register_core_logic(reg);
    register_core_cmp(reg);
    auto d = reg.dialect("lithos.genquery", 1);
    d.op("lithos.genquery.col", NodeCategory::Expr).attr("name", kTypeString, true).returns(kTypeAny);
    d.op("lithos.genquery.like", NodeCategory::Expr)
        .child("str", NodeCategory::Expr, kTypeString)
        .child("pattern", NodeCategory::Expr, kTypeString)
        .returns(kTypeBool);
    auto schema = reg.freeze().value();
    const auto op = [&](std::string_view name) { return *schema->find_op(name); };

    AstBuilder b;
    NodeId c_coll = b.node(op("lithos.genquery.col"), NodeCategory::Expr).attr("name", Value::from_string_view("coll")).build();
    NodeId l_coll = b.node(op("core.literal.str"), NodeCategory::Expr).attr("value", Value::from_string_view("/zone/proj")).build();
    NodeId p_coll = b.node(op("core.cmp.eq"), NodeCategory::Expr).child(c_coll).child(l_coll).build();

    NodeId c_size = b.node(op("lithos.genquery.col"), NodeCategory::Expr).attr("name", Value::from_string_view("size")).build();
    NodeId l_100 = b.node(op("core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(100)).build();
    NodeId p_size = b.node(op("core.cmp.gte"), NodeCategory::Expr).child(c_size).child(l_100).build();

    NodeId c_name = b.node(op("lithos.genquery.col"), NodeCategory::Expr).attr("name", Value::from_string_view("name")).build();
    NodeId l_bam = b.node(op("core.literal.str"), NodeCategory::Expr).attr("value", Value::from_string_view("%.bam")).build();
    NodeId p_like = b.node(op("lithos.genquery.like"), NodeCategory::Expr).child(c_name).child(l_bam).build();

    NodeId c_tier = b.node(op("lithos.genquery.col"), NodeCategory::Expr).attr("name", Value::from_string_view("tier")).build();
    NodeId l_hot = b.node(op("core.literal.str"), NodeCategory::Expr).attr("value", Value::from_string_view("hot")).build();
    NodeId p_tier = b.node(op("core.cmp.eq"), NodeCategory::Expr).child(c_tier).child(l_hot).build();

    NodeId p_or = b.node(op("core.logic.any_of"), NodeCategory::Expr).child(p_like).child(p_tier).build();
    NodeId root = b.node(op("core.logic.all_of"), NodeCategory::Expr).child(p_coll).child(p_size).child(p_or).build();
    b.add_root(root);

    PassManager pm;
    auto mod = pm.run(b.build_mutable(), *schema).value();

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    engine.bind_expr(op("lithos.genquery.col"), &handle_gq_col);
    engine.bind_expr(op("lithos.genquery.like"), &handle_gq_like);

    std::vector<CandidateRow> rows(1000);
    for (size_t i = 0; i < rows.size(); ++i) {
        rows[i] = CandidateRow{
            (i % 2 == 0) ? "/zone/proj" : "/zone/other",
            (i % 3 == 0) ? "sample_reads.bam" : "notes.txt",
            (i % 5 == 0) ? "hot" : "cold",
            static_cast<int64_t>(50 + (i % 200))
        };
    }

    EvalFrame frame;
    HostContext host;
    constexpr int kRounds = 1000;
    const size_t total_rows = rows.size() * kRounds;

    auto t0 = Clock::now();
    uint64_t matched = 0;
    for (int r = 0; r < kRounds; ++r) {
        for (const auto& row : rows) {
            host.set(kHostSlot, &row);
            auto res = engine.eval(*mod, mod->roots[0], frame, host);
            matched += (res.ok() && res.value.as_bool()) ? 1u : 0u;
        }
    }
    auto t1 = Clock::now();

    const double ns = std::chrono::duration<double, std::nano>(t1 - t0).count() / static_cast<double>(total_rows);
    std::printf("[bench_genquery_rows]    %7.1f ns/row   (%6.2f M rows/s)   matched=%llu\n",
                ns, 1000.0 / ns, static_cast<unsigned long long>(matched));

    // BytecodeVM side-by-side
    auto prog_res = compile_bytecode(mod, mod->roots[0], *schema, engine);
    if (!prog_res.ok()) std::abort();
    const BytecodeProgram& prog = *prog_res.value();

    t0 = Clock::now();
    uint64_t vm_matched = 0;
    for (int r = 0; r < kRounds; ++r) {
        for (const auto& row : rows) {
            host.set(kHostSlot, &row);
            auto res = BytecodeVM::run(prog, frame, host);
            vm_matched += (res.ok() && res.value.as_bool()) ? 1u : 0u;
        }
    }
    t1 = Clock::now();

    const double vm_ns = std::chrono::duration<double, std::nano>(t1 - t0).count() / static_cast<double>(total_rows);
    std::printf("[bench_genquery_rows_vm] %7.1f ns/row   (%6.2f M rows/s)   matched=%llu\n",
                vm_ns, 1000.0 / vm_ns, static_cast<unsigned long long>(vm_matched));

#ifdef DENDRON_HAS_NATIVE
    NativeCompiler nat_comp;
    auto nat_res = nat_comp.compile(mod, mod->roots[0], *schema, engine);
    if (nat_res.ok() && nat_res.value()->backend() == NativeBackend::NativeSo) {
        const auto& np = *nat_res.value();
        t0 = Clock::now();
        uint64_t nat_matched = 0;
        for (int r = 0; r < kRounds; ++r) {
            for (const auto& row : rows) {
                host.set(kHostSlot, &row);
                auto res = np.run(frame, host);
                nat_matched += (res.ok() && res.value.as_bool()) ? 1u : 0u;
            }
        }
        t1 = Clock::now();
        const double nat_ns = std::chrono::duration<double, std::nano>(t1 - t0).count() / static_cast<double>(total_rows);
        std::printf("[bench_genquery_nat]     %7.1f ns/row   (%6.2f M rows/s)   matched=%llu\n",
                    nat_ns, 1000.0 / nat_ns, static_cast<unsigned long long>(nat_matched));
    }
#endif
}

void bench_arith_loop() {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto schema = reg.freeze().value();
    const auto op = [&](std::string_view name) { return *schema->find_op(name); };

    ValueListEntries items;
    for (int i = 0; i < 64; ++i) items.push_back(Value::from_i64(i + 1));

    AstBuilder b;
    NodeId lit_0 = b.node(op("core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(0)).build();
    NodeId let_sum = b.node(op("core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("sum")).child(lit_0).build();
    NodeId lit_list = b.node(op("core.literal.list"), NodeCategory::Expr).attr("value", Value::from_list(std::move(items))).build();

    NodeId var_sum = b.node(op("core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("sum")).build();
    NodeId var_x = b.node(op("core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("x")).build();
    NodeId add = b.node(op("core.arith.add"), NodeCategory::Expr).child(var_sum).child(var_x).build();
    NodeId rebind = b.node(op("core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string_view("sum")).child(add).build();
    NodeId loop = b.node(op("core.control.for_each"), NodeCategory::Stmt).attr("var", Value::from_string_view("x")).child(lit_list).child(rebind).build();
    NodeId var_ret = b.node(op("core.control.var"), NodeCategory::Expr).attr("name", Value::from_string_view("sum")).build();
    NodeId ret = b.node(op("core.control.return"), NodeCategory::Stmt).child(var_ret).build();
    NodeId root = b.node(op("core.control.seq"), NodeCategory::Stmt).child(let_sum).child(loop).child(ret).build();
    b.add_root(root);

    PassManager pm;
    pm.enable_bind_locals(true);
    auto mod = pm.run(b.build_mutable(), *schema).value();

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    EvalFrame frame;
    HostContext host;

    constexpr int kIters = 50'000;
    auto t0 = Clock::now();
    int64_t acc = 0;
    for (int i = 0; i < kIters; ++i) {
        frame.reset();
        auto res = engine.exec(*mod, mod->roots[0], frame, host);
        acc += res.value.as_i64();
    }
    auto t1 = Clock::now();
    const double ns_per_loop = std::chrono::duration<double, std::nano>(t1 - t0).count() / kIters;
    const double ns_per_elem = ns_per_loop / 64.0;
    std::printf("[bench_arith_loop_64]    %7.1f ns/loop  (%5.1f ns/elem)     acc=%lld\n",
                ns_per_loop, ns_per_elem, static_cast<long long>(acc));

    // BytecodeVM side-by-side
    auto prog_res = compile_bytecode(mod, mod->roots[0], *schema, engine);
    if (!prog_res.ok()) std::abort();
    const BytecodeProgram& prog = *prog_res.value();

    t0 = Clock::now();
    int64_t vm_acc = 0;
    for (int i = 0; i < kIters; ++i) {
        frame.reset();
        auto res = BytecodeVM::run(prog, frame, host);
        vm_acc += res.value.as_i64();
    }
    t1 = Clock::now();
    const double vm_ns_per_loop = std::chrono::duration<double, std::nano>(t1 - t0).count() / kIters;
    const double vm_ns_per_elem = vm_ns_per_loop / 64.0;
    std::printf("[bench_arith_loop_64_vm] %7.1f ns/loop  (%5.1f ns/elem)     acc=%lld\n",
                vm_ns_per_loop, vm_ns_per_elem, static_cast<long long>(vm_acc));

#ifdef DENDRON_HAS_NATIVE
    NativeCompiler nat_comp;
    auto nat_res = nat_comp.compile(mod, mod->roots[0], *schema, engine);
    if (nat_res.ok() && nat_res.value()->backend() == NativeBackend::NativeSo) {
        const auto& np = *nat_res.value();
        t0 = Clock::now();
        int64_t nat_acc = 0;
        for (int i = 0; i < kIters; ++i) {
            frame.reset();
            auto res = np.run(frame, host);
            nat_acc += res.value.as_i64();
        }
        t1 = Clock::now();
        const double nat_ns_per_loop = std::chrono::duration<double, std::nano>(t1 - t0).count() / kIters;
        const double nat_ns_per_elem = nat_ns_per_loop / 64.0;
        std::printf("[bench_arith_loop_nat]   %7.1f ns/loop  (%5.1f ns/elem)     acc=%lld\n",
                    nat_ns_per_loop, nat_ns_per_elem, static_cast<long long>(nat_acc));
    }
#endif
}

void bench_codec_and_validate() {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto schema = reg.freeze().value();
    const auto op = [&](std::string_view name) { return *schema->find_op(name); };

    // Build a ~40-node policy-like AST
    AstBuilder b;
    std::vector<NodeId> stmts;
    for (int i = 0; i < 8; ++i) {
        NodeId a = b.node(op("core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(i)).build();
        NodeId c = b.node(op("core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(i + 10)).build();
        NodeId add = b.node(op("core.arith.add"), NodeCategory::Expr).child(a).child(c).build();
        NodeId lt = b.node(op("core.cmp.lt"), NodeCategory::Expr).child(add).child(c).build();
        NodeId ret = b.node(op("core.control.return"), NodeCategory::Stmt).child(lt).build();
        stmts.push_back(b.node(op("core.control.if"), NodeCategory::Stmt).child(lt).child(ret).build());
    }
    auto seq_b = b.node(op("core.control.seq"), NodeCategory::Stmt);
    for (NodeId s : stmts) seq_b.child(s);
    b.add_root(seq_b.build());
    auto raw_mod = b.build_mutable();
    Validator::validate(raw_mod, *schema);

    lite3cpp::Buffer wire;
    auto enc_res = encode_lite3(raw_mod, *schema, wire);
    if (!enc_res.ok()) std::abort();

    constexpr int kCodecIters = 10'000;

    // Encode benchmark (reusing buffer)
    auto t0 = Clock::now();
    size_t total_bytes = 0;
    for (int i = 0; i < kCodecIters; ++i) {
        auto r = encode_lite3(raw_mod, *schema, wire);
        do_not_optimize(r);
        total_bytes += wire.size();
    }
    auto t1 = Clock::now();
    const double enc_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / kCodecIters;

    // Decode (no validate, record_spans=true)
    DecodeOptions fast_opts;
    fast_opts.validate_on_decode = false;
    fast_opts.record_spans = true;
    t0 = Clock::now();
    size_t nodes_dec = 0;
    for (int i = 0; i < kCodecIters; ++i) {
        auto r = decode_lite3(wire, *schema, fast_opts);
        nodes_dec += r.value().nodes.size();
    }
    t1 = Clock::now();
    const double dec_fast_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / kCodecIters;

    // Decode (no validate, record_spans=false)
    DecodeOptions nospan_opts;
    nospan_opts.validate_on_decode = false;
    nospan_opts.record_spans = false;
    t0 = Clock::now();
    for (int i = 0; i < kCodecIters; ++i) {
        auto r = decode_lite3(wire, *schema, nospan_opts);
        nodes_dec += r.value().nodes.size();
    }
    t1 = Clock::now();
    const double dec_nospan_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / kCodecIters;

    // Decode + Validate (record_spans=true)
    DecodeOptions val_opts;
    val_opts.validate_on_decode = true;
    val_opts.record_spans = true;
    t0 = Clock::now();
    for (int i = 0; i < kCodecIters; ++i) {
        auto r = decode_lite3(wire, *schema, val_opts);
        nodes_dec += r.value().nodes.size();
    }
    t1 = Clock::now();
    const double dec_val_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / kCodecIters;

    // Decode + Validate (record_spans=false)
    DecodeOptions val_nospan_opts;
    val_nospan_opts.validate_on_decode = true;
    val_nospan_opts.record_spans = false;
    t0 = Clock::now();
    for (int i = 0; i < kCodecIters; ++i) {
        auto r = decode_lite3(wire, *schema, val_nospan_opts);
        nodes_dec += r.value().nodes.size();
    }
    t1 = Clock::now();
    const double dec_val_nospan_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / kCodecIters;

    std::printf("[bench_codec_encode_l3]  %7.2f us/enc   (%zu bytes, total=%zu)\n",
                enc_us, wire.size(), total_bytes);
    std::printf("[bench_codec_decode_l3]  %7.2f us/dec   (+validate: %6.2f us/dec, spans=true)\n",
                dec_fast_us, dec_val_us);
    std::printf("[bench_codec_decode_l3]  %7.2f us/dec   (+validate: %6.2f us/dec, spans=false, nodes=%zu)\n",
                dec_nospan_us, dec_val_nospan_us, nodes_dec);
}

void bench_lens_lite3() {
    auto schema = default_lens_schema();
    const auto op = [&](std::string_view name) { return *schema->find_op(name); };
    const auto hk = [](std::string_view s) { return lite3cpp::HashedKey(s); };

    constexpr int kWarmup = 5'000;
    constexpr int kIters = 200'000;

    // -------------------------------------------------------------------------
    // 1. bench_lens_projection: 12-field wide record -> 4-field projected + computed
    // -------------------------------------------------------------------------
    {
        lite3cpp::Buffer in;
        in.init_object();
        in.set_str(0, hk("id"), "obj-9001");
        in.set_i64(0, hk("size"), 65536);
        in.set_str(0, hk("mime"), "application/octet-stream");
        in.set_bool(0, hk("archived"), false);
        in.set_f64(0, hk("score"), 98.5);
        in.set_str(0, hk("region"), "us-east-1");
        in.set_str(0, hk("bucket"), "genomics-raw");
        in.set_i64(0, hk("replicas"), 3);
        in.set_str(0, hk("storage_class"), "standard");
        in.set_null(0, hk("deleted_at"));
        const std::byte digest[4] = {std::byte{0xCA}, std::byte{0xFE}, std::byte{0xBA}, std::byte{0xBE}};
        in.set_bytes(0, hk("digest"), digest);
        const size_t meta_ofs = in.set_obj(0, hk("meta"));
        in.set_str(meta_ofs, hk("owner"), "dr-smith");
        in.set_str(meta_ofs, hk("project"), "alpha");

        AstBuilder b;
        NodeId c1 = b.node(op("lite3.lens.copy_field"), NodeCategory::Stmt)
                        .attr("src", Value::from_string_view("id"))
                        .build();
        NodeId c2 = b.node(op("lite3.lens.copy_field"), NodeCategory::Stmt)
                        .attr("src", Value::from_string_view("meta.owner"))
                        .attr("dst", Value::from_string_view("owner_name"))
                        .build();
        NodeId c3 = b.node(op("lite3.lens.copy_field"), NodeCategory::Stmt)
                        .attr("src", Value::from_string_view("digest"))
                        .build();
        NodeId get_sz = b.node(op("lite3.lens.get"), NodeCategory::Expr)
                            .attr("path", Value::from_string_view("size"))
                            .build();
        NodeId lit_1024 = b.node(op("core.literal.i64"), NodeCategory::Expr)
                              .attr("value", Value::from_i64(1024))
                              .build();
        NodeId div_kb = b.node(op("core.arith.div"), NodeCategory::Expr)
                            .child(get_sz)
                            .child(lit_1024)
                            .build();
        NodeId s4 = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                        .attr("key", Value::from_string_view("size_kb"))
                        .child(div_kb)
                        .build();
        NodeId root = b.node(op("core.control.seq"), NodeCategory::Stmt)
                          .child(c1).child(c2).child(c3).child(s4).build();
        b.add_root(root);

        auto lens = CompiledLens::compile(b.build_mutable(), schema).value();
        const lite3cpp::BufferView in_view = in.view();
        lite3cpp::Buffer out;
        out.reserve(1024);

        for (int i = 0; i < kWarmup; ++i) {
            auto r = lens->apply(in_view, out);
            do_not_optimize(r);
        }

        g_alloc_count.store(0, std::memory_order_relaxed);
        g_count_allocs.store(true, std::memory_order_relaxed);
        auto t0 = Clock::now();
        uint64_t ok_cnt = 0;
        for (int i = 0; i < kIters; ++i) {
            auto r = lens->apply(in_view, out);
            ok_cnt += r.ok() ? 1u : 0u;
        }
        auto t1 = Clock::now();
        g_count_allocs.store(false, std::memory_order_relaxed);
        const uint64_t allocs = g_alloc_count.load(std::memory_order_relaxed);

        const double ns = std::chrono::duration<double, std::nano>(t1 - t0).count() / kIters;
        std::printf("[bench_lens_projection]  %7.1f ns/xform (%6.2f M/s)        allocs=%llu  ok=%llu\n",
                    ns, 1000.0 / ns, static_cast<unsigned long long>(allocs),
                    static_cast<unsigned long long>(ok_cnt));
    }

    // -------------------------------------------------------------------------
    // 2. bench_lens_redaction: clearance-aware copy_all_except + conditional mask
    // -------------------------------------------------------------------------
    {
        lite3cpp::Buffer in;
        in.init_object();
        in.set_str(0, hk("user"), "alice");
        in.set_str(0, hk("email"), "alice@example.org");
        in.set_str(0, hk("ssn"), "123-45-6789");
        in.set_str(0, hk("secret_token"), "tok_live_999");
        in.set_i64(0, hk("age"), 34);

        lite3cpp::Buffer guest_ctx;
        guest_ctx.init_object();
        guest_ctx.set_str(0, hk("role"), "guest");

        AstBuilder b;
        NodeId ctx_role = b.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                              .attr("path", Value::from_string_view("role"))
                              .build();
        NodeId lit_admin = b.node(op("core.literal.str"), NodeCategory::Expr)
                               .attr("value", Value::from_string_view("admin"))
                               .build();
        NodeId is_admin = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                              .child(ctx_role).child(lit_admin).build();
        NodeId admin_branch = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();

        ValueListEntries excl;
        excl.push_back(Value::from_string("secret_token"));
        NodeId copy_exc = b.node(op("lite3.lens.copy_all_except"), NodeCategory::Stmt)
                              .attr("keys", Value::from_list(std::move(excl)))
                              .build();
        NodeId mask_val = b.node(op("core.literal.str"), NodeCategory::Expr)
                              .attr("value", Value::from_string_view("***-**-****"))
                              .build();
        NodeId mask_ssn = b.node(op("lite3.lens.mask"), NodeCategory::Stmt)
                              .attr("key", Value::from_string_view("ssn"))
                              .child(mask_val)
                              .build();
        NodeId guest_branch = b.node(op("core.control.seq"), NodeCategory::Stmt)
                                  .child(copy_exc).child(mask_ssn).build();
        NodeId root = b.node(op("core.control.if"), NodeCategory::Stmt)
                          .child(is_admin).child(admin_branch).child(guest_branch).build();
        b.add_root(root);

        auto lens = CompiledLens::compile(b.build_mutable(), schema).value();
        const lite3cpp::BufferView in_view = in.view();
        const lite3cpp::BufferView ctx_view = guest_ctx.view();
        lite3cpp::Buffer out;
        out.reserve(1024);

        for (int i = 0; i < kWarmup; ++i) {
            auto r = lens->apply(in_view, out, ctx_view);
            do_not_optimize(r);
        }

        g_alloc_count.store(0, std::memory_order_relaxed);
        g_count_allocs.store(true, std::memory_order_relaxed);
        auto t0 = Clock::now();
        uint64_t ok_cnt = 0;
        for (int i = 0; i < kIters; ++i) {
            auto r = lens->apply(in_view, out, ctx_view);
            ok_cnt += r.ok() ? 1u : 0u;
        }
        auto t1 = Clock::now();
        g_count_allocs.store(false, std::memory_order_relaxed);
        const uint64_t allocs = g_alloc_count.load(std::memory_order_relaxed);

        const double ns = std::chrono::duration<double, std::nano>(t1 - t0).count() / kIters;
        std::printf("[bench_lens_redaction]   %7.1f ns/xform (%6.2f M/s)        allocs=%llu  ok=%llu\n",
                    ns, 1000.0 / ns, static_cast<unsigned long long>(allocs),
                    static_cast<unsigned long long>(ok_cnt));
    }

    // -------------------------------------------------------------------------
    // 3. bench_lens_migration: v1 -> v2 schema migration
    // -------------------------------------------------------------------------
    {
        lite3cpp::Buffer v1;
        v1.init_object();
        v1.set_i64(0, hk("schema_version"), 1);
        v1.set_str(0, hk("owner_uid"), "alice");
        v1.set_i64(0, hk("bytes"), 2048);
        v1.set_str(0, hk("path"), "/zone/projects/sample.bam");

        AstBuilder b;
        NodeId copy_all = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId get_ver = b.node(op("lite3.lens.get"), NodeCategory::Expr)
                             .attr("path", Value::from_string_view("schema_version"))
                             .build();
        NodeId lit_2_cmp = b.node(op("core.literal.i64"), NodeCategory::Expr)
                               .attr("value", Value::from_i64(2))
                               .build();
        NodeId is_v1 = b.node(op("core.cmp.lt"), NodeCategory::Expr)
                           .child(get_ver).child(lit_2_cmp).build();
        NodeId ren_owner = b.node(op("lite3.lens.rename"), NodeCategory::Stmt)
                               .attr("from", Value::from_string_view("owner_uid"))
                               .attr("to", Value::from_string_view("principal_id"))
                               .build();
        NodeId ren_bytes = b.node(op("lite3.lens.rename"), NodeCategory::Stmt)
                               .attr("from", Value::from_string_view("bytes"))
                               .attr("to", Value::from_string_view("size_bytes"))
                               .build();
        NodeId lit_hot = b.node(op("core.literal.str"), NodeCategory::Expr)
                             .attr("value", Value::from_string_view("hot"))
                             .build();
        NodeId set_tier = b.node(op("lite3.lens.set_if_missing"), NodeCategory::Stmt)
                              .attr("key", Value::from_string_view("tier"))
                              .child(lit_hot)
                              .build();
        NodeId lit_2_set = b.node(op("core.literal.i64"), NodeCategory::Expr)
                               .attr("value", Value::from_i64(2))
                               .build();
        NodeId set_ver = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                             .attr("key", Value::from_string_view("schema_version"))
                             .child(lit_2_set)
                             .build();
        NodeId migrate_body = b.node(op("core.control.seq"), NodeCategory::Stmt)
                                  .child(ren_owner).child(ren_bytes)
                                  .child(set_tier).child(set_ver).build();
        NodeId if_v1 = b.node(op("core.control.if"), NodeCategory::Stmt)
                           .child(is_v1).child(migrate_body).build();
        NodeId root = b.node(op("core.control.seq"), NodeCategory::Stmt)
                          .child(copy_all).child(if_v1).build();
        b.add_root(root);

        auto lens = CompiledLens::compile(b.build_mutable(), schema).value();
        const lite3cpp::BufferView in_view = v1.view();
        lite3cpp::Buffer out;
        out.reserve(1024);

        for (int i = 0; i < kWarmup; ++i) {
            auto r = lens->apply(in_view, out);
            do_not_optimize(r);
        }

        g_alloc_count.store(0, std::memory_order_relaxed);
        g_count_allocs.store(true, std::memory_order_relaxed);
        auto t0 = Clock::now();
        uint64_t ok_cnt = 0;
        for (int i = 0; i < kIters; ++i) {
            auto r = lens->apply(in_view, out);
            ok_cnt += r.ok() ? 1u : 0u;
        }
        auto t1 = Clock::now();
        g_count_allocs.store(false, std::memory_order_relaxed);
        const uint64_t allocs = g_alloc_count.load(std::memory_order_relaxed);

        const double ns = std::chrono::duration<double, std::nano>(t1 - t0).count() / kIters;
        std::printf("[bench_lens_migration]   %7.1f ns/xform (%6.2f M/s)        allocs=%llu  ok=%llu\n",
                    ns, 1000.0 / ns, static_cast<unsigned long long>(allocs),
                    static_cast<unsigned long long>(ok_cnt));
    }
}

void bench_crypto_and_base64() {
    using namespace dendron::synth;
    std::vector<uint8_t> payload4k(4096);
    for (size_t i = 0; i < payload4k.size(); ++i) {
        payload4k[i] = static_cast<uint8_t>((i * 31u + 7u) & 0xFFu);
    }
    std::vector<uint8_t> payload1k(payload4k.begin(), payload4k.begin() + 1024);
    const std::vector<uint8_t> key(32, 0x5Au);

    constexpr int kShaIters = 20000;
    uint64_t sink = 0;
    for (int i = 0; i < 1000; ++i) {
        auto d = sha256_bytes(payload4k);
        sink ^= d[0];
    }
    auto t0 = Clock::now();
    for (int i = 0; i < kShaIters; ++i) {
        auto d = sha256_bytes(payload4k);
        sink ^= d[0];
    }
    auto t1 = Clock::now();
    const double sha_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / kShaIters;
    std::printf("[bench_sha256_4kb]       %7.2f us/hash  (%6.1f MB/s)       sink=%llu\n",
                sha_us, (4096.0 / sha_us), static_cast<unsigned long long>(sink));

    constexpr int kHmacIters = 20000;
    for (int i = 0; i < 1000; ++i) {
        auto h = hmac_sha256_hex(key, payload1k);
        sink ^= static_cast<uint8_t>(h[0]);
    }
    t0 = Clock::now();
    for (int i = 0; i < kHmacIters; ++i) {
        auto h = hmac_sha256_hex(key, payload1k);
        sink ^= static_cast<uint8_t>(h[0]);
    }
    t1 = Clock::now();
    const double hmac_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / kHmacIters;
    std::printf("[bench_hmac_sha256_1kb]  %7.2f us/mac   (%6.1f MB/s)       sink=%llu\n",
                hmac_us, (1024.0 / hmac_us), static_cast<unsigned long long>(sink));

    constexpr int kB64Iters = 50000;
    std::string b64;
    for (int i = 0; i < 1000; ++i) {
        b64 = base64_encode(payload1k);
        auto dec = base64_decode(b64);
        sink ^= dec ? dec->size() : 0u;
    }
    t0 = Clock::now();
    for (int i = 0; i < kB64Iters; ++i) {
        b64 = base64_encode(payload1k);
        auto dec = base64_decode(b64);
        sink ^= dec ? dec->size() : 0u;
    }
    t1 = Clock::now();
    const double b64_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / kB64Iters;
    std::printf("[bench_base64_1kb_rt]    %7.2f us/rt    (%6.1f MB/s)       sink=%llu\n",
                b64_us, (1024.0 / b64_us), static_cast<unsigned long long>(sink));
}

} // namespace

int main() {
    std::printf("sizeof(Value)=%zu, sizeof(Node)=%zu, sizeof(AttrEntry)=%zu, sizeof(EvalFrame)=%zu\n",
                sizeof(dendron::Value), sizeof(dendron::Node),
                sizeof(dendron::AttrEntry), sizeof(dendron::EvalFrame));
    bench_pep_policy();
    bench_genquery_rows();
    bench_arith_loop();
    bench_codec_and_validate();
    bench_lens_lite3();
    bench_crypto_and_base64();
    return 0;
}
