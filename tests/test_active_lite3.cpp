#include "dendron/active_lite3.hpp"
#include "dendron/ast.hpp"
#include "dendron/bytecode.hpp"
#include "dendron/dialects.hpp"
#include "dendron/engine.hpp"
#include "dendron/pass.hpp"
#include "test_main.hpp"

#include "buffer.hpp"
#include "json.hpp"
#include "utils/hash.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <unordered_map>

static_assert(!std::is_copy_constructible_v<dendron::ActiveType>, "ActiveType must not be copyable");
static_assert(!std::is_copy_assignable_v<dendron::ActiveType>, "ActiveType must not be copy-assignable");
static_assert(!std::is_move_constructible_v<dendron::ActiveType>, "ActiveType must not be movable");
static_assert(!std::is_move_assignable_v<dendron::ActiveType>, "ActiveType must not be move-assignable");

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

lite3cpp::HashedKey hk(std::string_view s) { return lite3cpp::HashedKey(s); }

}  // namespace

TEST(active_dialect_old_new_get_and_property_inlining) {
    auto schema = default_active_schema();
    ASSERT_TRUE(schema != nullptr);
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    ASSERT_TRUE(schema->find_op("lite3.active.old_get").has_value());
    ASSERT_TRUE(schema->find_op("lite3.active.old_has").has_value());
    ASSERT_TRUE(schema->find_op("lite3.active.new_get").has_value());
    ASSERT_TRUE(schema->find_op("lite3.active.new_has").has_value());
    ASSERT_TRUE(schema->find_op("lite3.active.prop").has_value());
    ASSERT_TRUE(schema->find_op("lite3.active.old_prop").has_value());
    ASSERT_TRUE(schema->find_op("lite3.active.new_prop").has_value());

    // Property: is_locked := get("worm") > ctx_get("now_us")
    AstBuilder pb;
    NodeId p_worm = pb.node(op("lite3.lens.get"), NodeCategory::Expr)
                        .attr("path", Value::from_string("worm"))
                        .build();
    NodeId p_now = pb.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                       .attr("path", Value::from_string("now_us"))
                       .build();
    NodeId p_root = pb.node(op("core.cmp.gt"), NodeCategory::Expr)
                        .child(p_worm)
                        .child(p_now)
                        .build();
    pb.add_root(p_root);
    auto prop_is_locked = std::make_shared<AstModule>(pb.build_mutable());

    // Nested property: still_protected := prop("is_locked") && has("meta.region")
    AstBuilder pb2;
    NodeId p2_locked = pb2.node(op("lite3.active.prop"), NodeCategory::Expr)
                           .attr("name", Value::from_string("is_locked"))
                           .build();
    NodeId p2_has_reg = pb2.node(op("lite3.lens.has"), NodeCategory::Expr)
                            .attr("path", Value::from_string("meta.region"))
                            .build();
    NodeId p2_root = pb2.node(op("core.logic.all_of"), NodeCategory::Expr)
                         .child(p2_locked)
                         .child(p2_has_reg)
                         .build();
    pb2.add_root(p2_root);
    auto prop_still_protected = std::make_shared<AstModule>(pb2.build_mutable());

    // Guard: (!old_prop("is_locked")) || (new_get("worm") >= old_get("worm"))
    AstBuilder gb;
    gb.set_schema_fingerprint(schema->fingerprint());
    NodeId old_locked = gb.node(op("lite3.active.old_prop"), NodeCategory::Expr)
                            .attr("name", Value::from_string("is_locked"))
                            .build();
    NodeId not_locked = gb.node(op("core.logic.not"), NodeCategory::Expr)
                            .child(old_locked)
                            .build();
    NodeId new_w = gb.node(op("lite3.active.new_get"), NodeCategory::Expr)
                       .attr("path", Value::from_string("worm"))
                       .build();
    NodeId old_w = gb.node(op("lite3.active.old_get"), NodeCategory::Expr)
                       .attr("path", Value::from_string("worm"))
                       .build();
    NodeId gte = gb.node(op("core.cmp.gte"), NodeCategory::Expr)
                     .child(new_w)
                     .child(old_w)
                     .build();
    NodeId g_root = gb.node(op("core.logic.any_of"), NodeCategory::Expr)
                        .child(not_locked)
                        .child(gte)
                        .build();
    gb.add_root(g_root);

    std::unordered_map<std::string, std::shared_ptr<const AstModule>> props;
    props["is_locked"] = prop_is_locked;
    props["still_protected"] = prop_still_protected;

    auto inlined = inline_active_properties(gb.build_mutable(), *schema, props);
    ASSERT_TRUE(inlined.ok());
    ASSERT_EQ(inlined.value().schema_fingerprint, schema->fingerprint());

    PassManager pm;
    pm.add_transform(&constant_fold);
    auto sealed = pm.run(inlined.value(), *schema);
    ASSERT_TRUE(sealed.ok());

    ExecutionEngine engine(*schema);
    bind_lite3_active_handlers(engine, *schema);
    auto prog = compile_bytecode(sealed.value(), sealed.value()->roots[0], *schema, engine);
    ASSERT_TRUE(prog.ok());

    lite3cpp::Buffer old_b(256), new_b(256), ctx_b(128);
    old_b.init_object();
    old_b.set_i64(0, hk("worm"), 5000);
    const size_t old_meta = old_b.set_obj(0, hk("meta"));
    old_b.set_str(old_meta, hk("region"), "us-east-1");

    new_b.init_object();
    new_b.set_i64(0, hk("worm"), 4000);
    const size_t new_meta = new_b.set_obj(0, hk("meta"));
    new_b.set_str(new_meta, hk("region"), "eu-west-1");

    ctx_b.init_object();
    ctx_b.set_i64(0, hk("now_us"), 1000);

    LensContext lctx{old_b.view(), nullptr, ctx_b.view()};
    ActiveContext actx{old_b.view(), new_b.view()};
    HostContext host;
    host.set(kLensContextHostSlot, &lctx);
    host.set(kActiveContextHostSlot, &actx);
    EvalFrame frame;

    // Locked (5000 > 1000) and shortened (4000 < 5000) -> false
    ExecResult r1 = BytecodeVM::run(*prog.value(), frame, host);
    ASSERT_TRUE(r1.ok());
    ASSERT_EQ(r1.value.as_bool(), false);

    // Extend (6000 >= 5000) -> true
    new_b.set_i64(0, hk("worm"), 6000);
    actx.new_in = new_b.view();
    frame.reset();
    ExecResult r2 = BytecodeVM::run(*prog.value(), frame, host);
    ASSERT_TRUE(r2.ok());
    ASSERT_EQ(r2.value.as_bool(), true);

    // Test new_prop and old_prop with asymmetric old_in vs new_in (and empty lctx.in so any
    // accidental un-rewritten lite3.lens.get/has would fail!).
    // old_b: worm=5000 (>1000 => locked), meta.region="us-east-1", only_in_old=1
    // new_b: worm=500  (<=1000 => unlocked), meta.region="eu-west-1", only_in_new=1
    old_b.set_i64(0, hk("only_in_old"), 1);
    new_b.set_i64(0, hk("worm"), 500);
    new_b.set_i64(0, hk("only_in_new"), 1);
    actx.old_in = old_b.view();
    actx.new_in = new_b.view();
    lctx.in = lite3cpp::BufferView{};

    {
        AstBuilder b;
        NodeId old_prot = b.node(op("lite3.active.old_prop"), NodeCategory::Expr)
                              .attr("name", Value::from_string("still_protected"))
                              .build();
        NodeId new_prot = b.node(op("lite3.active.new_prop"), NodeCategory::Expr)
                              .attr("name", Value::from_string("still_protected"))
                              .build();
        NodeId not_new_prot = b.node(op("core.logic.not"), NodeCategory::Expr)
                                  .child(new_prot)
                                  .build();
        NodeId old_has_reg = b.node(op("lite3.active.old_has"), NodeCategory::Expr)
                                 .attr("path", Value::from_string("meta.region"))
                                 .build();
        NodeId new_has_reg = b.node(op("lite3.active.new_has"), NodeCategory::Expr)
                                 .attr("path", Value::from_string("meta.region"))
                                 .build();
        NodeId old_has_only_old = b.node(op("lite3.active.old_has"), NodeCategory::Expr)
                                      .attr("path", Value::from_string("only_in_old"))
                                      .build();
        NodeId new_has_only_old = b.node(op("lite3.active.new_has"), NodeCategory::Expr)
                                      .attr("path", Value::from_string("only_in_old"))
                                      .build();
        NodeId not_new_only_old = b.node(op("core.logic.not"), NodeCategory::Expr)
                                      .child(new_has_only_old)
                                      .build();
        NodeId new_has_only_new = b.node(op("lite3.active.new_has"), NodeCategory::Expr)
                                      .attr("path", Value::from_string("only_in_new"))
                                      .build();
        NodeId old_has_only_new = b.node(op("lite3.active.old_has"), NodeCategory::Expr)
                                      .attr("path", Value::from_string("only_in_new"))
                                      .build();
        NodeId not_old_only_new = b.node(op("core.logic.not"), NodeCategory::Expr)
                                      .child(old_has_only_new)
                                      .build();
        NodeId old_missing_has = b.node(op("lite3.active.old_has"), NodeCategory::Expr)
                                     .attr("path", Value::from_string("meta.nonexistent"))
                                     .build();
        NodeId not_old_missing = b.node(op("core.logic.not"), NodeCategory::Expr)
                                     .child(old_missing_has)
                                     .build();
        NodeId new_missing_has = b.node(op("lite3.active.new_has"), NodeCategory::Expr)
                                     .attr("path", Value::from_string("missing_top"))
                                     .build();
        NodeId not_new_missing = b.node(op("core.logic.not"), NodeCategory::Expr)
                                     .child(new_missing_has)
                                     .build();
        NodeId old_reg = b.node(op("lite3.active.old_get"), NodeCategory::Expr)
                             .attr("path", Value::from_string("meta.region"))
                             .build();
        NodeId eq_old_reg = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                                .child(old_reg)
                                .child(b.node(op("core.literal.str"), NodeCategory::Expr)
                                           .attr("value", Value::from_string("us-east-1"))
                                           .build())
                                .build();
        NodeId new_reg = b.node(op("lite3.active.new_get"), NodeCategory::Expr)
                             .attr("path", Value::from_string("meta.region"))
                             .build();
        NodeId eq_new_reg = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                                .child(new_reg)
                                .child(b.node(op("core.literal.str"), NodeCategory::Expr)
                                           .attr("value", Value::from_string("eu-west-1"))
                                           .build())
                                .build();
        NodeId all_ok = b.node(op("core.logic.all_of"), NodeCategory::Expr)
                            .child(old_prot)
                            .child(not_new_prot)
                            .child(old_has_reg)
                            .child(new_has_reg)
                            .child(old_has_only_old)
                            .child(not_new_only_old)
                            .child(new_has_only_new)
                            .child(not_old_only_new)
                            .child(not_old_missing)
                            .child(not_new_missing)
                            .child(eq_old_reg)
                            .child(eq_new_reg)
                            .build();
        b.add_root(all_ok);

        auto inl2 = inline_active_properties(b.build_mutable(), *schema, props);
        ASSERT_TRUE(inl2.ok());
        auto s2 = pm.run(inl2.value(), *schema);
        ASSERT_TRUE(s2.ok());
        auto p2 = compile_bytecode(s2.value(), s2.value()->roots[0], *schema, engine);
        ASSERT_TRUE(p2.ok());

        frame.reset();
        ExecResult r3 = BytecodeVM::run(*p2.value(), frame, host);
        ASSERT_TRUE(r3.ok());
        ASSERT_EQ(r3.value.as_bool(), true);

        // Missing old_get / new_get must yield Value::null()
        AstBuilder b_miss;
        NodeId mg = b_miss.node(op("lite3.active.old_get"), NodeCategory::Expr)
                        .attr("path", Value::from_string("does_not_exist"))
                        .build();
        b_miss.add_root(mg);
        auto sm = pm.run(b_miss.build_mutable(), *schema);
        ASSERT_TRUE(sm.ok());
        auto pm_prog = compile_bytecode(sm.value(), sm.value()->roots[0], *schema, engine);
        ASSERT_TRUE(pm_prog.ok());
        frame.reset();
        ExecResult r_miss = BytecodeVM::run(*pm_prog.value(), frame, host);
        ASSERT_TRUE(r_miss.ok());
        ASSERT_TRUE(r_miss.value.is_null());

        AstBuilder b_miss_new;
        NodeId mgn = b_miss_new.node(op("lite3.active.new_get"), NodeCategory::Expr)
                         .attr("path", Value::from_string("meta.nope"))
                         .build();
        b_miss_new.add_root(mgn);
        auto smn = pm.run(b_miss_new.build_mutable(), *schema);
        ASSERT_TRUE(smn.ok());
        auto pmn_prog = compile_bytecode(smn.value(), smn.value()->roots[0], *schema, engine);
        ASSERT_TRUE(pmn_prog.ok());
        frame.reset();
        ExecResult r_miss_n = BytecodeVM::run(*pmn_prog.value(), frame, host);
        ASSERT_TRUE(r_miss_n.ok());
        ASSERT_TRUE(r_miss_n.value.is_null());
    }

    // Diamond property reuse (DAG, not a cycle) must succeed
    {
        AstBuilder b;
        NodeId p1 = b.node(op("lite3.active.prop"), NodeCategory::Expr)
                        .attr("name", Value::from_string("is_locked"))
                        .build();
        NodeId p2 = b.node(op("lite3.active.prop"), NodeCategory::Expr)
                        .attr("name", Value::from_string("is_locked"))
                        .build();
        NodeId both = b.node(op("core.logic.all_of"), NodeCategory::Expr)
                          .child(p1)
                          .child(p2)
                          .build();
        b.add_root(both);
        auto res = inline_active_properties(b.build_mutable(), *schema, props);
        ASSERT_TRUE(res.ok());
    }

    // Invoking un-inlined prop/old_prop/new_prop at runtime must fail with DomainValidationFailed
    for (std::string_view prop_op : {"lite3.active.prop", "lite3.active.old_prop", "lite3.active.new_prop"}) {
        AstBuilder b;
        NodeId r = b.node(op(prop_op), NodeCategory::Expr)
                       .attr("name", Value::from_string("is_locked"))
                       .build();
        b.add_root(r);
        auto mod = b.build_mutable();
        frame.reset();
        ExecResult r_un = engine.eval(mod, mod.roots[0], frame, host);
        ASSERT_FALSE(r_un.ok());
        ASSERT_EQ(r_un.error, ErrorCode::DomainValidationFailed);
    }
}

TEST(active_property_inlining_rejects_cycles) {
    auto schema = default_active_schema();
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    auto make_prop_ref = [&](std::string_view target) {
        AstBuilder b;
        NodeId r = b.node(op("lite3.active.prop"), NodeCategory::Expr)
                       .attr("name", Value::from_string_view(target))
                       .build();
        b.add_root(r);
        return std::make_shared<AstModule>(b.build_mutable());
    };

    std::unordered_map<std::string, std::shared_ptr<const AstModule>> props;
    props["a"] = make_prop_ref("b");
    props["b"] = make_prop_ref("a");

    auto res = inline_active_properties(*props["a"], *schema, props);
    ASSERT_FALSE(res.ok());
    ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::CycleDetected);

    // Direct self-cycle (a -> a) must return CycleDetected
    std::unordered_map<std::string, std::shared_ptr<const AstModule>> self_cycle;
    self_cycle["a"] = make_prop_ref("a");
    auto res_self = inline_active_properties(*self_cycle["a"], *schema, self_cycle);
    ASSERT_FALSE(res_self.ok());
    ASSERT_EQ(res_self.diagnostics()[0].code, ErrorCode::CycleDetected);

    // Missing property must return DomainValidationFailed
    auto missing_ref = make_prop_ref("nonexistent");
    auto res_missing = inline_active_properties(*missing_ref, *schema, props);
    ASSERT_FALSE(res_missing.ok());
    ASSERT_EQ(res_missing.diagnostics()[0].code, ErrorCode::DomainValidationFailed);

    // Exact depth boundary: depth 32 succeeds, depth 33 fails with DepthLimitExceeded
    std::unordered_map<std::string, std::shared_ptr<const AstModule>> depth_props;
    for (int i = 0; i < 32; ++i) {
        depth_props["p" + std::to_string(i)] = make_prop_ref("p" + std::to_string(i + 1));
    }
    {
        AstBuilder b;
        NodeId r = b.node(op("core.literal.bool"), NodeCategory::Expr)
                       .attr("value", Value::from_bool(true))
                       .build();
        b.add_root(r);
        depth_props["p32"] = std::make_shared<AstModule>(b.build_mutable());
    }
    auto res_depth_32 = inline_active_properties(*depth_props["p0"], *schema, depth_props);
    ASSERT_TRUE(res_depth_32.ok());

    // Extend chain by one more hop (depth 33) -> DepthLimitExceeded
    depth_props["p32"] = make_prop_ref("p33");
    {
        AstBuilder b;
        NodeId r = b.node(op("core.literal.bool"), NodeCategory::Expr)
                       .attr("value", Value::from_bool(true))
                       .build();
        b.add_root(r);
        depth_props["p33"] = std::make_shared<AstModule>(b.build_mutable());
    }
    auto res_depth_33 = inline_active_properties(*depth_props["p0"], *schema, depth_props);
    ASSERT_FALSE(res_depth_33.ok());
    ASSERT_EQ(res_depth_33.diagnostics()[0].code, ErrorCode::DepthLimitExceeded);

    // Diamond-bomb property graph (depth 15, 2^16 - 1 = 65535 nodes) must fail fast with NodeLimitExceeded
    std::unordered_map<std::string, std::shared_ptr<const AstModule>> bomb_props;
    for (int i = 0; i < 15; ++i) {
        const std::string next = "d" + std::to_string(i + 1);
        AstBuilder b;
        NodeId c1 = b.node(op("lite3.active.prop"), NodeCategory::Expr)
                        .attr("name", Value::from_string(next))
                        .build();
        NodeId c2 = b.node(op("lite3.active.prop"), NodeCategory::Expr)
                        .attr("name", Value::from_string(next))
                        .build();
        NodeId r = b.node(op("core.logic.all_of"), NodeCategory::Expr)
                       .child(c1)
                       .child(c2)
                       .build();
        b.add_root(r);
        bomb_props["d" + std::to_string(i)] = std::make_shared<AstModule>(b.build_mutable());
    }
    {
        AstBuilder b;
        NodeId r = b.node(op("core.literal.bool"), NodeCategory::Expr)
                       .attr("value", Value::from_bool(true))
                       .build();
        b.add_root(r);
        bomb_props["d15"] = std::make_shared<AstModule>(b.build_mutable());
    }
    auto res_bomb = inline_active_properties(*bomb_props["d0"], *schema, bomb_props);
    ASSERT_FALSE(res_bomb.ok());
    ASSERT_EQ(res_bomb.diagnostics()[0].code, ErrorCode::NodeLimitExceeded);
}

TEST(active_property_inlining_validates_malformed_prop_nodes) {
    auto schema = default_active_schema();
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    std::unordered_map<std::string, std::shared_ptr<const AstModule>> props;
    {
        AstBuilder b;
        NodeId r = b.node(op("core.literal.bool"), NodeCategory::Expr)
                       .attr("value", Value::from_bool(true))
                       .build();
        b.add_root(r);
        props["ok"] = std::make_shared<AstModule>(b.build_mutable());
    }

    // Extra child -> ArityMismatch
    {
        AstBuilder b;
        NodeId extra = b.node(op("core.literal.i64"), NodeCategory::Expr)
                           .attr("value", Value::from_i64(1))
                           .build();
        NodeId r = b.node(op("lite3.active.prop"), NodeCategory::Expr)
                       .attr("name", Value::from_string("ok"))
                       .child(extra)
                       .build();
        b.add_root(r);
        auto res = inline_active_properties(b.build_mutable(), *schema, props);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::ArityMismatch);
    }

    // Unknown attribute -> UnknownAttr
    {
        AstBuilder b;
        NodeId r = b.node(op("lite3.active.old_prop"), NodeCategory::Expr)
                       .attr("name", Value::from_string("ok"))
                       .attr("bogus", Value::from_i64(42))
                       .build();
        b.add_root(r);
        auto res = inline_active_properties(b.build_mutable(), *schema, props);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::UnknownAttr);
    }

    // Duplicate attribute -> DuplicateDefinition
    {
        AstBuilder b;
        NodeId r = b.node(op("lite3.active.new_prop"), NodeCategory::Expr)
                       .attr("name", Value::from_string("ok"))
                       .attr("name", Value::from_string("ok"))
                       .build();
        b.add_root(r);
        auto res = inline_active_properties(b.build_mutable(), *schema, props);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::DuplicateDefinition);
    }

    // Wrong category (Stmt instead of Expr) -> CategoryMismatch
    {
        AstBuilder b;
        NodeId r = b.node(op("lite3.active.prop"), NodeCategory::Stmt)
                       .attr("name", Value::from_string("ok"))
                       .build();
        b.add_root(r);
        auto res = inline_active_properties(b.build_mutable(), *schema, props);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::CategoryMismatch);
    }

    // Reserved "ui" Map attribute is allowed; non-Map "ui" -> AttrTypeMismatch
    {
        ValueMapEntries ui_map;
        ui_map.emplace_back("label", Value::from_string("OkProp"));
        AstBuilder b;
        NodeId r = b.node(op("lite3.active.prop"), NodeCategory::Expr)
                       .attr("name", Value::from_string("ok"))
                       .attr("ui", Value::from_map(std::move(ui_map)))
                       .build();
        b.add_root(r);
        auto res = inline_active_properties(b.build_mutable(), *schema, props);
        ASSERT_TRUE(res.ok());
    }
    {
        AstBuilder b;
        NodeId r = b.node(op("lite3.active.prop"), NodeCategory::Expr)
                       .attr("name", Value::from_string("ok"))
                       .attr("ui", Value::from_string("not_a_map"))
                       .build();
        b.add_root(r);
        auto res = inline_active_properties(b.build_mutable(), *schema, props);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::AttrTypeMismatch);
    }
}

TEST(active_self_prop_diverse_types_long_keys_and_edge_cases) {
    auto schema = default_active_schema();
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    ExecutionEngine engine(*schema);
    bind_lite3_active_handlers(engine, *schema);
    PassManager pm;
    pm.add_transform(&constant_fold);

    auto compile_expr = [&](const AstModule& mod) {
        auto sealed = pm.run(mod, *schema);
        assert(sealed.ok());
        auto prog = compile_bytecode(sealed.value(), sealed.value()->roots[0], *schema, engine);
        assert(prog.ok());
        return std::move(prog.value());
    };

    // 1. End-to-end execution of TargetView::Self lite3.active.prop reading LensContext::in
    {
        AstBuilder pb;
        NodeId get_v = pb.node(op("lite3.lens.get"), NodeCategory::Expr)
                           .attr("path", Value::from_string("score"))
                           .build();
        NodeId gt = pb.node(op("core.cmp.gte"), NodeCategory::Expr)
                        .child(get_v)
                        .child(pb.node(op("core.literal.i64"), NodeCategory::Expr)
                                   .attr("value", Value::from_i64(50))
                                   .build())
                        .build();
        pb.add_root(gt);

        std::unordered_map<std::string, std::shared_ptr<const AstModule>> props;
        props["passing"] = std::make_shared<AstModule>(pb.build_mutable());

        AstBuilder caller;
        NodeId p = caller.node(op("lite3.active.prop"), NodeCategory::Expr)
                       .attr("name", Value::from_string("passing"))
                       .build();
        caller.add_root(p);

        auto inl = inline_active_properties(caller.build_mutable(), *schema, props);
        ASSERT_TRUE(inl.ok());
        auto prog = compile_expr(inl.value());

        lite3cpp::Buffer self_b(128);
        self_b.init_object();
        self_b.set_i64(0, hk("score"), 75);

        // Leave ActiveContext unset so only LensContext::in is available.
        LensContext lctx{self_b.view(), nullptr, {}};
        HostContext host;
        host.set(kLensContextHostSlot, &lctx);
        EvalFrame frame;

        ExecResult r1 = BytecodeVM::run(*prog, frame, host);
        ASSERT_TRUE(r1.ok());
        ASSERT_EQ(r1.value.as_bool(), true);

        self_b.set_i64(0, hk("score"), 20);
        lctx.in = self_b.view();
        frame.reset();
        ExecResult r2 = BytecodeVM::run(*prog, frame, host);
        ASSERT_TRUE(r2.ok());
        ASSERT_EQ(r2.value.as_bool(), false);
    }

    // 2. Diverse Lite3 types (Bool, Float64, Bytes, Null, Object, Array) & >32-byte key fallback
    const std::string long_key = "very_long_key_exceeding_thirty_two_bytes_total";
    ASSERT_GT(long_key.size(), 32u);

    lite3cpp::Buffer old_b(512), new_b(512);
    old_b.init_object();
    old_b.set_bool(0, hk("flag"), true);
    old_b.set_f64(0, hk("ratio"), 3.25);
    const std::array<std::byte, 4> raw_bytes = {
        std::byte{0xDE}, std::byte{0xAD}, std::byte{0xBE}, std::byte{0xEF}};
    old_b.set_bytes(0, hk("blob"), raw_bytes);
    old_b.set_null(0, hk("empty"));
    const size_t obj_ofs = old_b.set_obj(0, hk("sub_obj"));
    old_b.set_i64(obj_ofs, hk("k"), 7);
    const size_t arr_ofs = old_b.set_arr(0, hk("sub_arr"));
    old_b.arr_append_i64(arr_ofs, 9);
    old_b.set_i64(0, hk(long_key), 987654);

    new_b.init_object();
    new_b.set_bool(0, hk("flag"), false);
    new_b.set_f64(0, hk("ratio"), 1.5);
    new_b.set_i64(0, hk(long_key), 123456);

    ActiveContext actx{old_b.view(), new_b.view()};
    HostContext host;
    host.set(kActiveContextHostSlot, &actx);
    EvalFrame frame;

    auto run_op = [&](std::string_view op_name, std::string_view path, HostContext& h) {
        AstBuilder b;
        NodeId r = b.node(op(op_name), NodeCategory::Expr)
                       .attr("path", Value::from_string_view(path))
                       .build();
        b.add_root(r);
        auto prog = compile_expr(b.build_mutable());
        frame.reset();
        return BytecodeVM::run(*prog, frame, h);
    };

    // Bool
    auto r_bool_old = run_op("lite3.active.old_get", "flag", host);
    ASSERT_TRUE(r_bool_old.ok());
    ASSERT_EQ(r_bool_old.value.tag(), ValueTag::Bool);
    ASSERT_EQ(r_bool_old.value.as_bool(), true);

    auto r_bool_new = run_op("lite3.active.new_get", "flag", host);
    ASSERT_TRUE(r_bool_new.ok());
    ASSERT_EQ(r_bool_new.value.as_bool(), false);

    // Float64
    auto r_f64_old = run_op("lite3.active.old_get", "ratio", host);
    ASSERT_TRUE(r_f64_old.ok());
    ASSERT_EQ(r_f64_old.value.tag(), ValueTag::Float64);
    ASSERT_EQ(r_f64_old.value.as_f64(), 3.25);

    auto r_f64_new = run_op("lite3.active.new_get", "ratio", host);
    ASSERT_TRUE(r_f64_new.ok());
    ASSERT_EQ(r_f64_new.value.as_f64(), 1.5);

    // Bytes (zero-copy view)
    auto r_bytes = run_op("lite3.active.old_get", "blob", host);
    ASSERT_TRUE(r_bytes.ok());
    ASSERT_EQ(r_bytes.value.tag(), ValueTag::BytesView);
    ASSERT_EQ(r_bytes.value.as_bytes_view().size, raw_bytes.size());
    ASSERT_EQ(std::memcmp(r_bytes.value.as_bytes_view().data, raw_bytes.data(), raw_bytes.size()), 0);

    // Null key exists (has == true) and reads as Null
    auto r_null_has = run_op("lite3.active.old_has", "empty", host);
    ASSERT_TRUE(r_null_has.ok());
    ASSERT_EQ(r_null_has.value.as_bool(), true);
    auto r_null_get = run_op("lite3.active.old_get", "empty", host);
    ASSERT_TRUE(r_null_get.ok());
    ASSERT_TRUE(r_null_get.value.is_null());

    // Object & Array: has == true, scalar get returns Null (matching lite3.lens.get)
    ASSERT_EQ(run_op("lite3.active.old_has", "sub_obj", host).value.as_bool(), true);
    ASSERT_TRUE(run_op("lite3.active.old_get", "sub_obj", host).value.is_null());
    ASSERT_EQ(run_op("lite3.active.old_has", "sub_arr", host).value.as_bool(), true);
    ASSERT_TRUE(run_op("lite3.active.old_get", "sub_arr", host).value.is_null());

    // >32-byte key fallback (bypasses 32-byte FastKeySlot cache)
    ASSERT_EQ(run_op("lite3.active.old_has", long_key, host).value.as_bool(), true);
    ASSERT_EQ(run_op("lite3.active.old_get", long_key, host).value.as_i64(), 987654);
    ASSERT_EQ(run_op("lite3.active.new_has", long_key, host).value.as_bool(), true);
    ASSERT_EQ(run_op("lite3.active.new_get", long_key, host).value.as_i64(), 123456);

    // 3. Missing ActiveContext (slot unset) -> null / false
    HostContext empty_host;
    ASSERT_TRUE(run_op("lite3.active.old_get", "flag", empty_host).value.is_null());
    ASSERT_EQ(run_op("lite3.active.old_has", "flag", empty_host).value.as_bool(), false);
    ASSERT_TRUE(run_op("lite3.active.new_get", "flag", empty_host).value.is_null());
    ASSERT_EQ(run_op("lite3.active.new_has", "flag", empty_host).value.as_bool(), false);

    // 4. Invalid BufferView (too small, or root is Array instead of Object) -> null / false
    const std::array<uint8_t, 4> tiny_bytes = {1, 2, 3, 4};
    lite3cpp::Buffer arr_root(128);
    arr_root.init_array();
    arr_root.arr_append_i64(0, 42);

    ActiveContext bad_actx{
        lite3cpp::BufferView(tiny_bytes.data(), tiny_bytes.size()),
        arr_root.view(),
    };
    HostContext bad_host;
    bad_host.set(kActiveContextHostSlot, &bad_actx);
    ASSERT_TRUE(run_op("lite3.active.old_get", "flag", bad_host).value.is_null());
    ASSERT_EQ(run_op("lite3.active.old_has", "flag", bad_host).value.as_bool(), false);
    ASSERT_TRUE(run_op("lite3.active.new_get", "flag", bad_host).value.is_null());
    ASSERT_EQ(run_op("lite3.active.new_has", "flag", bad_host).value.as_bool(), false);
}

TEST(active_handlers_zero_alloc_steady_state) {
    auto schema = default_active_schema();
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    // Expression exercising all 4 runtime ops on both fast-path single-segment keys
    // and nested dotted paths:
    //   old_has("worm") && new_has("meta.region")
    //   && (new_get("worm") >= old_get("worm"))
    //   && (new_get("meta.region") == old_get("meta.region"))
    AstBuilder b;
    NodeId c1 = b.node(op("lite3.active.old_has"), NodeCategory::Expr)
                    .attr("path", Value::from_string("worm"))
                    .build();
    NodeId c2 = b.node(op("lite3.active.new_has"), NodeCategory::Expr)
                    .attr("path", Value::from_string("meta.region"))
                    .build();
    NodeId c3 = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                    .child(b.node(op("lite3.active.new_get"), NodeCategory::Expr)
                               .attr("path", Value::from_string("worm"))
                               .build())
                    .child(b.node(op("lite3.active.old_get"), NodeCategory::Expr)
                               .attr("path", Value::from_string("worm"))
                               .build())
                    .build();
    NodeId c4 = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                    .child(b.node(op("lite3.active.new_get"), NodeCategory::Expr)
                               .attr("path", Value::from_string("meta.region"))
                               .build())
                    .child(b.node(op("lite3.active.old_get"), NodeCategory::Expr)
                               .attr("path", Value::from_string("meta.region"))
                               .build())
                    .build();
    NodeId root = b.node(op("core.logic.all_of"), NodeCategory::Expr)
                      .child(c1)
                      .child(c2)
                      .child(c3)
                      .child(c4)
                      .build();
    b.add_root(root);

    PassManager pm;
    pm.add_transform(&constant_fold);
    auto sealed = pm.run(b.build_mutable(), *schema);
    ASSERT_TRUE(sealed.ok());

    ExecutionEngine engine(*schema);
    bind_lite3_active_handlers(engine, *schema);
    auto prog = compile_bytecode(sealed.value(), sealed.value()->roots[0], *schema, engine);
    ASSERT_TRUE(prog.ok());

    lite3cpp::Buffer old_b(256), new_b(256);
    old_b.init_object();
    old_b.set_i64(0, hk("worm"), 1000);
    const size_t om = old_b.set_obj(0, hk("meta"));
    old_b.set_str(om, hk("region"), "us-east-1");

    new_b.init_object();
    new_b.set_i64(0, hk("worm"), 2000);
    const size_t nm = new_b.set_obj(0, hk("meta"));
    new_b.set_str(nm, hk("region"), "us-east-1");

    ActiveContext actx{old_b.view(), new_b.view()};
    HostContext host;
    host.set(kActiveContextHostSlot, &actx);
    EvalFrame frame;

    // Warmup populates thread_local FastKeySlot cache.
    ExecResult warm = BytecodeVM::run(*prog.value(), frame, host);
    ASSERT_TRUE(warm.ok());
    ASSERT_EQ(warm.value.as_bool(), true);

    g_allocs.store(0, std::memory_order_relaxed);
    g_counting.store(true, std::memory_order_relaxed);
    for (int i = 0; i < 1000; ++i) {
        frame.reset();
        ExecResult r = BytecodeVM::run(*prog.value(), frame, host);
        if (!r.ok() || !r.value.as_bool()) {
            g_counting.store(false, std::memory_order_relaxed);
            ASSERT_TRUE(false);
        }
    }
    g_counting.store(false, std::memory_order_relaxed);
    ASSERT_EQ(g_allocs.load(std::memory_order_relaxed), 0u);
}

TEST(active_type_shape_invariants_properties_and_mixins) {
    auto schema = default_active_schema();
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    auto make_str_lit = [&](AstBuilder& b, std::string_view s) {
        return b.node(op("core.literal.str"), NodeCategory::Expr)
            .attr("value", Value::from_string_view(s))
            .build();
    };
    auto make_i64_lit = [&](AstBuilder& b, int64_t v) {
        return b.node(op("core.literal.i64"), NodeCategory::Expr)
            .attr("value", Value::from_i64(v))
            .build();
    };
    auto make_get = [&](AstBuilder& b, std::string_view path) {
        return b.node(op("lite3.lens.get"), NodeCategory::Expr)
            .attr("path", Value::from_string_view(path))
            .build();
    };
    auto make_has = [&](AstBuilder& b, std::string_view path) {
        return b.node(op("lite3.lens.has"), NodeCategory::Expr)
            .attr("path", Value::from_string_view(path))
            .build();
    };
    auto make_field = [](std::string name,
                         TypeId type,
                         bool required = false,
                         std::vector<std::string> enums = {},
                         std::optional<int64_t> min_i = std::nullopt,
                         std::optional<int64_t> max_i = std::nullopt,
                         std::optional<double> min_f = std::nullopt,
                         std::optional<double> max_f = std::nullopt) {
        FieldSpec f;
        f.name = std::move(name);
        f.type = type;
        f.required = required;
        f.enum_values = std::move(enums);
        f.min_i64 = min_i;
        f.max_i64 = max_i;
        f.min_f64 = min_f;
        f.max_f64 = max_f;
        return f;
    };

    // 1. Define base mixin traits.Timestamped@1 and derived mixin traits.Auditable@1 (transitive!)
    ActiveTypeDef ts_def;
    ts_def.name = "traits.Timestamped";
    ts_def.version = "1";
    ts_def.fields.push_back(make_field("created_us", kTypeInt64, false, {}, 0));
    auto ts_res = ActiveType::compile(ts_def, nullptr, schema);
    ASSERT_TRUE(ts_res.ok());

    ActiveTypeRegistry reg;
    ASSERT_TRUE(reg.register_type(ts_res.value()));

    ActiveTypeDef auditable_def;
    auditable_def.name = "traits.Auditable";
    auditable_def.version = "1";
    auditable_def.description = "Auditable trait";
    auditable_def.mixins = {"traits.Timestamped"};  // latest resolution without @ver
    auditable_def.fields.push_back(make_field("meta.actor", kTypeString, true));
    auditable_def.fields.push_back(
        make_field("meta.region", kTypeString, false, {"us-east-1", "eu-west-1", "ap-south-1"}));

    // Mixin property: has_actor := has("meta.actor")
    {
        AstBuilder b;
        b.add_root(make_has(b, "meta.actor"));
        auditable_def.properties.emplace_back("has_actor", b.finish());
    }
    // Mixin invariant: actor_nonempty := get("meta.actor") != ""
    {
        AstBuilder b;
        NodeId neq = b.node(op("core.cmp.neq"), NodeCategory::Expr)
                         .child(make_get(b, "meta.actor"))
                         .child(make_str_lit(b, ""))
                         .build();
        b.add_root(neq);
        auditable_def.invariants.emplace_back("actor_nonempty", b.finish());
    }

    auto auditable_res = ActiveType::compile(auditable_def, &reg, schema);
    ASSERT_TRUE(auditable_res.ok());
    auto auditable = auditable_res.value();
    ASSERT_EQ(auditable->qualified_name(), "traits.Auditable@1");
    ASSERT_NE(auditable->type_fingerprint(), 0u);
    ASSERT_TRUE(reg.register_type(auditable));

    // 2. Define concrete demo.Sample@1 mixing in traits.Auditable@1 and traits.Timestamped@1 (diamond DAG!)
    ActiveTypeDef sample_def;
    sample_def.name = "demo.Sample";
    sample_def.version = "1";
    sample_def.mixins = {"traits.Auditable@1", "traits.Timestamped@1"};
    sample_def.fields.push_back(make_field("status", kTypeString, true, {"open", "closed"}));
    sample_def.fields.push_back(make_field("amount", kTypeInt64, true, {}, 0, 1000));
    sample_def.fields.push_back(make_field("discount", kTypeInt64, false, {}, 0));
    sample_def.fields.push_back(
        make_field("score", kTypeFloat64, false, {}, std::nullopt, std::nullopt, 0.0, 100.0));
    // Narrow mixin field meta.region to required and restrict enum
    sample_def.fields.push_back(
        make_field("meta.region", kTypeString, true, {"us-east-1", "eu-west-1"}));

    // Cross-field invariant: (!has("discount")) || (get("discount") <= get("amount"))
    {
        AstBuilder b;
        NodeId no_disc = b.node(op("core.logic.not"), NodeCategory::Expr)
                             .child(make_has(b, "discount"))
                             .build();
        NodeId le = b.node(op("core.cmp.lte"), NodeCategory::Expr)
                        .child(make_get(b, "discount"))
                        .child(make_get(b, "amount"))
                        .build();
        NodeId ok = b.node(op("core.logic.any_of"), NodeCategory::Expr)
                        .child(no_disc)
                        .child(le)
                        .build();
        b.add_root(ok);
        sample_def.invariants.emplace_back("discount_le_amount", b.finish());
    }

    // Computed property using core.logic.ite: tier := (get("amount") >= 500) ? "high" : "normal"
    {
        AstBuilder b;
        NodeId cond = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                          .child(make_get(b, "amount"))
                          .child(make_i64_lit(b, 500))
                          .build();
        NodeId ite = b.node(op("core.logic.ite"), NodeCategory::Expr)
                         .child(cond)
                         .child(make_str_lit(b, "high"))
                         .child(make_str_lit(b, "normal"))
                         .build();
        b.add_root(ite);
        sample_def.properties.emplace_back("tier", b.finish());
    }
    // Computed property referencing inherited mixin property via lite3.active.prop
    {
        AstBuilder b;
        NodeId p_actor = b.node(op("lite3.active.prop"), NodeCategory::Expr)
                             .attr("name", Value::from_string("has_actor"))
                             .build();
        NodeId high = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                          .child(b.node(op("lite3.active.prop"), NodeCategory::Expr)
                                     .attr("name", Value::from_string("tier"))
                                     .build())
                          .child(make_str_lit(b, "high"))
                          .build();
        NodeId both = b.node(op("core.logic.all_of"), NodeCategory::Expr)
                          .child(p_actor)
                          .child(high)
                          .build();
        b.add_root(both);
        sample_def.properties.emplace_back("audited_high", b.finish());
    }

    auto sample_res = ActiveType::compile(sample_def, &reg, schema);
    ASSERT_TRUE(sample_res.ok());
    auto sample = sample_res.value();
    ASSERT_EQ(sample->qualified_name(), "demo.Sample@1");

    // Deterministic fingerprint check
    auto sample_res2 = ActiveType::compile(sample_def, &reg, schema);
    ASSERT_TRUE(sample_res2.ok());
    ASSERT_EQ(sample->type_fingerprint(), sample_res2.value()->type_fingerprint());

    // Changing any field changes fingerprint
    ActiveTypeDef modified_def = sample_def;
    modified_def.fields[1].max_i64 = 2000;
    auto modified_res = ActiveType::compile(modified_def, &reg, schema);
    ASSERT_TRUE(modified_res.ok());
    ASSERT_NE(sample->type_fingerprint(), modified_res.value()->type_fingerprint());

    // Helper to build a valid Lite3 object
    auto make_valid_buf = []() {
        lite3cpp::Buffer b(512);
        b.init_object();
        const size_t meta = b.set_obj(0, hk("meta"));
        b.set_str(meta, hk("actor"), "alice");
        b.set_str(meta, hk("region"), "us-east-1");
        b.set_str(0, hk("status"), "open");
        b.set_i64(0, hk("amount"), 600);
        b.set_i64(0, hk("discount"), 100);
        b.set_f64(0, hk("score"), 87.5);
        b.set_i64(0, hk("created_us"), 1234567);
        return b;
    };

    EvalFrame frame;
    {
        auto b = make_valid_buf();
        auto sr = sample->validate_shape(b.view());
        ASSERT_TRUE(sr.ok);
        ASSERT_EQ(sr.error, ErrorCode::Ok);

        auto vr = sample->validate(b.view(), frame);
        ASSERT_TRUE(vr.ok);
        ASSERT_EQ(vr.error, ErrorCode::Ok);

        // Computed property (core.logic.ite) -> "high"
        auto pr_tier = sample->eval_property(b.view(), "tier", frame);
        ASSERT_TRUE(pr_tier.ok());
        ASSERT_EQ(pr_tier.value.as_string_view(), "high");

        // Inherited mixin property -> true
        auto pr_actor = sample->eval_property(b.view(), "has_actor", frame);
        ASSERT_TRUE(pr_actor.ok());
        ASSERT_EQ(pr_actor.value.as_bool(), true);

        // Composed property referencing both mixin property and own property -> true
        auto pr_ah = sample->eval_property(b.view(), "audited_high", frame);
        ASSERT_TRUE(pr_ah.ok());
        ASSERT_EQ(pr_ah.value.as_bool(), true);

        // Unknown property -> UnknownOp
        auto pr_unknown = sample->eval_property(b.view(), "no_such_prop", frame);
        ASSERT_FALSE(pr_unknown.ok());
        ASSERT_EQ(pr_unknown.error, ErrorCode::UnknownOp);
    }

    // Lower amount -> "normal" tier; also test Int64 value accepted for kTypeFloat64 field
    // and optional Null field passes while required Null fails
    {
        auto b = make_valid_buf();
        b.set_i64(0, hk("amount"), 200);
        b.set_i64(0, hk("score"), 50);
        b.set_null(0, hk("created_us"));
        auto vr = sample->validate(b.view(), frame);
        ASSERT_TRUE(vr.ok);
        auto pr_tier = sample->eval_property(b.view(), "tier", frame);
        ASSERT_TRUE(pr_tier.ok());
        ASSERT_EQ(pr_tier.value.as_string_view(), "normal");

        // Transitive mixin field created_us min_i64=0 enforced
        b.set_i64(0, hk("created_us"), -5);
        auto sr_ts = sample->validate_shape(b.view());
        ASSERT_FALSE(sr_ts.ok);
        ASSERT_EQ(sr_ts.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(sr_ts.check_name, "created_us");
    }

    // Dotted field missing -> MissingRequiredAttr
    {
        lite3cpp::Buffer b(256);
        b.init_object();
        const size_t meta = b.set_obj(0, hk("meta"));
        b.set_str(meta, hk("region"), "us-east-1");
        b.set_str(0, hk("status"), "open");
        b.set_i64(0, hk("amount"), 100);
        auto sr = sample->validate_shape(b.view());
        ASSERT_FALSE(sr.ok);
        ASSERT_EQ(sr.error, ErrorCode::MissingRequiredAttr);
        ASSERT_EQ(sr.check_name, "meta.actor");
    }

    // Required field explicitly Null -> MissingRequiredAttr
    {
        auto b = make_valid_buf();
        b.set_null(0, hk("status"));
        auto sr = sample->validate_shape(b.view());
        ASSERT_FALSE(sr.ok);
        ASSERT_EQ(sr.error, ErrorCode::MissingRequiredAttr);
        ASSERT_EQ(sr.check_name, "status");
    }

    // Enum constraint failure (and narrowed mixin enum rejects "ap-south-1")
    {
        auto b = make_valid_buf();
        b.set_str(0, hk("status"), "pending");
        auto sr = sample->validate_shape(b.view());
        ASSERT_FALSE(sr.ok);
        ASSERT_EQ(sr.error, ErrorCode::EnumConstraintViolation);
        ASSERT_EQ(sr.check_name, "status");
    }
    {
        auto b = make_valid_buf();
        const size_t meta = b.get_obj(0, hk("meta"));
        b.set_str(meta, hk("region"), "ap-south-1");
        auto sr = sample->validate_shape(b.view());
        ASSERT_FALSE(sr.ok);
        ASSERT_EQ(sr.error, ErrorCode::EnumConstraintViolation);
        ASSERT_EQ(sr.check_name, "meta.region");
    }

    // Numeric min/max failures (i64 and f64)
    {
        auto b = make_valid_buf();
        b.set_i64(0, hk("amount"), -1);
        auto sr = sample->validate_shape(b.view());
        ASSERT_FALSE(sr.ok);
        ASSERT_EQ(sr.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(sr.check_name, "amount");
    }
    {
        auto b = make_valid_buf();
        b.set_i64(0, hk("amount"), 1001);
        auto sr = sample->validate_shape(b.view());
        ASSERT_FALSE(sr.ok);
        ASSERT_EQ(sr.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(sr.check_name, "amount");
    }
    {
        auto b = make_valid_buf();
        b.set_f64(0, hk("score"), 100.5);
        auto sr = sample->validate_shape(b.view());
        ASSERT_FALSE(sr.ok);
        ASSERT_EQ(sr.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(sr.check_name, "score");
    }

    // Cross-field invariant failure: discount > amount
    {
        auto b = make_valid_buf();
        b.set_i64(0, hk("amount"), 100);
        b.set_i64(0, hk("discount"), 150);
        auto sr = sample->validate_shape(b.view());
        ASSERT_TRUE(sr.ok);
        auto vr = sample->validate(b.view(), frame);
        ASSERT_FALSE(vr.ok);
        ASSERT_EQ(vr.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(vr.check_name, "discount_le_amount");
    }

    // Inherited mixin invariant failure: meta.actor == ""
    {
        auto b = make_valid_buf();
        const size_t meta = b.get_obj(0, hk("meta"));
        b.set_str(meta, hk("actor"), "");
        auto vr = sample->validate(b.view(), frame);
        ASSERT_FALSE(vr.ok);
        ASSERT_EQ(vr.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(vr.check_name, "actor_nonempty");
    }

    // Malformed / non-Object root BufferView -> fail closed with WireDecodeError
    {
        const std::array<uint8_t, 4> tiny = {1, 2, 3, 4};
        lite3cpp::BufferView bad(tiny.data(), tiny.size());
        auto sr = sample->validate_shape(bad);
        ASSERT_FALSE(sr.ok);
        ASSERT_EQ(sr.error, ErrorCode::WireDecodeError);
        auto vr = sample->validate(bad, frame);
        ASSERT_FALSE(vr.ok);
        ASSERT_EQ(vr.error, ErrorCode::WireDecodeError);
        auto pr = sample->eval_property(bad, "tier", frame);
        ASSERT_FALSE(pr.ok());
        ASSERT_EQ(pr.error, ErrorCode::WireDecodeError);

        // Also malformed ctx fails closed
        auto valid_b = make_valid_buf();
        auto vr_bad_ctx = sample->validate(valid_b.view(), frame, bad);
        ASSERT_FALSE(vr_bad_ctx.ok);
        ASSERT_EQ(vr_bad_ctx.error, ErrorCode::WireDecodeError);
        auto pr_bad_ctx = sample->eval_property(valid_b.view(), "tier", frame, bad);
        ASSERT_FALSE(pr_bad_ctx.ok());
        ASSERT_EQ(pr_bad_ctx.error, ErrorCode::WireDecodeError);
    }

    // Non-bool invariant fails closed with TypeMismatch
    {
        ActiveTypeDef bad_inv_def;
        bad_inv_def.name = "demo.NonBoolInv";
        bad_inv_def.version = "1";
        AstBuilder b;
        b.add_root(make_i64_lit(b, 42));
        bad_inv_def.invariants.emplace_back("not_a_bool", b.finish());
        auto r = ActiveType::compile(bad_inv_def, nullptr, schema);
        ASSERT_TRUE(r.ok());
        auto obj = make_valid_buf();
        auto vr = r.value()->validate(obj.view(), frame);
        ASSERT_FALSE(vr.ok);
        ASSERT_EQ(vr.error, ErrorCode::TypeMismatch);
        ASSERT_EQ(vr.check_name, "not_a_bool");
    }

    // Mixin cycle rejection: direct self-cycle and 2-hop indirect cycle
    {
        ActiveTypeDef self_cyc;
        self_cyc.name = "cycle.Self";
        self_cyc.version = "1";
        self_cyc.mixins = {"cycle.Self@1"};
        auto r = ActiveType::compile(self_cyc, &reg, schema);
        ASSERT_FALSE(r.ok());
        ASSERT_EQ(r.diagnostics()[0].code, ErrorCode::CycleDetected);
    }
    {
        ActiveTypeRegistry cyc_reg;
        ActiveTypeDef a_base;
        a_base.name = "cycle.A";
        a_base.version = "1";
        auto a_res = ActiveType::compile(a_base, &cyc_reg, schema);
        ASSERT_TRUE(a_res.ok());
        ASSERT_TRUE(cyc_reg.register_type(a_res.value()));

        ActiveTypeDef b_def;
        b_def.name = "cycle.B";
        b_def.version = "1";
        b_def.mixins = {"cycle.A@1"};
        auto b_res = ActiveType::compile(b_def, &cyc_reg, schema);
        ASSERT_TRUE(b_res.ok());
        ASSERT_TRUE(cyc_reg.register_type(b_res.value()));

        ActiveTypeDef a_cyc;
        a_cyc.name = "cycle.A";
        a_cyc.version = "1";
        a_cyc.mixins = {"cycle.B@1"};
        auto cyc_res = ActiveType::compile(a_cyc, &cyc_reg, schema);
        ASSERT_FALSE(cyc_res.ok());
        ASSERT_EQ(cyc_res.diagnostics()[0].code, ErrorCode::CycleDetected);
    }

    // Missing mixin registry when mixins non-empty -> DomainValidationFailed
    {
        ActiveTypeDef missing_reg = sample_def;
        auto r = ActiveType::compile(missing_reg, nullptr, schema);
        ASSERT_FALSE(r.ok());
        ASSERT_EQ(r.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }

    // Field type conflict between mixin (kTypeString) and concrete type (kTypeInt64) -> TypeMismatch
    {
        ActiveTypeDef conflict_def;
        conflict_def.name = "demo.Conflict";
        conflict_def.version = "1";
        conflict_def.mixins = {"traits.Auditable@1"};
        conflict_def.fields.push_back(make_field("meta.actor", kTypeInt64, true));
        auto r = ActiveType::compile(conflict_def, &reg, schema);
        ASSERT_FALSE(r.ok());
        ASSERT_EQ(r.diagnostics()[0].code, ErrorCode::TypeMismatch);
    }

    // Invalid FieldSpec cases -> DomainValidationFailed
    {
        ActiveTypeDef bad_field;
        bad_field.name = "demo.BadField";
        bad_field.version = "1";
        bad_field.fields.push_back(make_field("a..b", kTypeString));
        auto r = ActiveType::compile(bad_field, nullptr, schema);
        ASSERT_FALSE(r.ok());
        ASSERT_EQ(r.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }
    {
        ActiveTypeDef bad_bounds;
        bad_bounds.name = "demo.BadBounds";
        bad_bounds.version = "1";
        bad_bounds.fields.push_back(make_field("n", kTypeInt64, false, {}, 10, 5));
        auto r = ActiveType::compile(bad_bounds, nullptr, schema);
        ASSERT_FALSE(r.ok());
        ASSERT_EQ(r.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }
    {
        ActiveTypeDef bad_enum;
        bad_enum.name = "demo.BadEnum";
        bad_enum.version = "1";
        bad_enum.fields.push_back(make_field("n", kTypeInt64, false, {"x"}));
        auto r = ActiveType::compile(bad_enum, nullptr, schema);
        ASSERT_FALSE(r.ok());
        ASSERT_EQ(r.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }
}

TEST(active_type_zero_alloc_hot_path) {
    auto schema = default_active_schema();
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    ActiveTypeDef def;
    def.name = "perf.Record";
    def.version = "1";
    {
        FieldSpec f;
        f.name = "meta.region";
        f.type = kTypeString;
        f.required = true;
        f.enum_values = {"us-east-1", "eu-west-1"};
        def.fields.push_back(std::move(f));
    }
    {
        FieldSpec f;
        f.name = "amount";
        f.type = kTypeInt64;
        f.required = true;
        f.min_i64 = 0;
        f.max_i64 = 100000;
        def.fields.push_back(std::move(f));
    }
    {
        FieldSpec f;
        f.name = "discount";
        f.type = kTypeInt64;
        f.required = false;
        f.min_i64 = 0;
        def.fields.push_back(std::move(f));
    }

    // Invariant: get("discount") <= get("amount")
    {
        AstBuilder b;
        NodeId le = b.node(op("core.cmp.lte"), NodeCategory::Expr)
                        .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                   .attr("path", Value::from_string("discount"))
                                   .build())
                        .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                   .attr("path", Value::from_string("amount"))
                                   .build())
                        .build();
        b.add_root(le);
        def.invariants.emplace_back("discount_le_amount", b.finish());
    }
    // Computed property: tier := (get("amount") >= 500) ? "high" : "normal"
    {
        AstBuilder b;
        NodeId cond = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                          .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                     .attr("path", Value::from_string("amount"))
                                     .build())
                          .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                     .attr("value", Value::from_i64(500))
                                     .build())
                          .build();
        NodeId ite = b.node(op("core.logic.ite"), NodeCategory::Expr)
                         .child(cond)
                         .child(b.node(op("core.literal.str"), NodeCategory::Expr)
                                    .attr("value", Value::from_string("high"))
                                    .build())
                         .child(b.node(op("core.literal.str"), NodeCategory::Expr)
                                    .attr("value", Value::from_string("normal"))
                                    .build())
                         .build();
        b.add_root(ite);
        def.properties.emplace_back("tier", b.finish());
    }
    // Transition guard: new_get("amount") >= old_get("amount")
    //                   && new_prop("tier") == old_prop("tier")
    //                   && (new_get("amount") - old_get("amount")) <= ctx_get("max_delta")
    {
        AstBuilder b;
        NodeId amt_ok = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                            .child(b.node(op("lite3.active.new_get"), NodeCategory::Expr)
                                       .attr("path", Value::from_string("amount"))
                                       .build())
                            .child(b.node(op("lite3.active.old_get"), NodeCategory::Expr)
                                       .attr("path", Value::from_string("amount"))
                                       .build())
                            .build();
        NodeId tier_eq = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                             .child(b.node(op("lite3.active.new_prop"), NodeCategory::Expr)
                                        .attr("name", Value::from_string("tier"))
                                        .build())
                             .child(b.node(op("lite3.active.old_prop"), NodeCategory::Expr)
                                        .attr("name", Value::from_string("tier"))
                                        .build())
                             .build();
        NodeId delta_ok = b.node(op("core.cmp.lte"), NodeCategory::Expr)
                              .child(b.node(op("core.arith.sub"), NodeCategory::Expr)
                                         .child(b.node(op("lite3.active.new_get"), NodeCategory::Expr)
                                                    .attr("path", Value::from_string("amount"))
                                                    .build())
                                         .child(b.node(op("lite3.active.old_get"), NodeCategory::Expr)
                                                    .attr("path", Value::from_string("amount"))
                                                    .build())
                                         .build())
                              .child(b.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                                         .attr("path", Value::from_string("max_delta"))
                                         .build())
                              .build();
        NodeId all_ok = b.node(op("core.logic.all_of"), NodeCategory::Expr)
                            .child(amt_ok)
                            .child(tier_eq)
                            .child(delta_ok)
                            .build();
        b.add_root(all_ok);
        def.transition_guards.emplace_back("amount_monotonic_same_tier", b.finish());
    }

    auto compiled = ActiveType::compile(def, nullptr, schema);
    ASSERT_TRUE(compiled.ok());
    const auto& type = *compiled.value();

    lite3cpp::Buffer buf(512);
    buf.init_object();
    const size_t meta = buf.set_obj(0, hk("meta"));
    buf.set_str(meta, hk("region"), "us-east-1");
    buf.set_i64(0, hk("amount"), 750);
    buf.set_i64(0, hk("discount"), 50);
    const lite3cpp::BufferView view = buf.view();

    lite3cpp::Buffer buf2(512);
    buf2.init_object();
    const size_t meta2 = buf2.set_obj(0, hk("meta"));
    buf2.set_str(meta2, hk("region"), "us-east-1");
    buf2.set_i64(0, hk("amount"), 900);
    buf2.set_i64(0, hk("discount"), 50);
    const lite3cpp::BufferView view2 = buf2.view();

    lite3cpp::Buffer ctx_b(128);
    ctx_b.init_object();
    ctx_b.set_i64(0, hk("max_delta"), 500);
    const lite3cpp::BufferView ctx_view = ctx_b.view();

    EvalFrame frame;
    // Warmup
    ASSERT_TRUE(type.validate(view, frame, ctx_view).ok);
    auto warm_p = type.eval_property(view, "tier", frame, ctx_view);
    ASSERT_TRUE(warm_p.ok());
    ASSERT_EQ(warm_p.value.as_string_view(), "high");
    ASSERT_TRUE(type.can_transition(view, view2, frame, ctx_view).ok);

    g_allocs.store(0, std::memory_order_relaxed);
    g_counting.store(true, std::memory_order_relaxed);
    for (int i = 0; i < 10000; ++i) {
        auto vr = type.validate(view, frame, ctx_view);
        if (!vr.ok) {
            g_counting.store(false, std::memory_order_relaxed);
            ASSERT_TRUE(false);
        }
        auto pr = type.eval_property(view, "tier", frame, ctx_view);
        if (!pr.ok() || pr.value.as_string_view() != "high") {
            g_counting.store(false, std::memory_order_relaxed);
            ASSERT_TRUE(false);
        }
        auto gr = type.can_transition(view, view2, frame, ctx_view);
        if (!gr.ok) {
            g_counting.store(false, std::memory_order_relaxed);
            ASSERT_TRUE(false);
        }
    }
    g_counting.store(false, std::memory_order_relaxed);
    ASSERT_EQ(g_allocs.load(std::memory_order_relaxed), 0u);
}

TEST(active_type_registry_resolution) {
    auto schema = default_active_schema();

    ActiveTypeDef v1_def;
    v1_def.name = "demo.Order";
    v1_def.version = "1";
    {
        FieldSpec f;
        f.name = "id";
        f.type = kTypeString;
        f.required = true;
        v1_def.fields.push_back(std::move(f));
    }
    auto v1 = ActiveType::compile(v1_def, nullptr, schema).value();

    ActiveTypeDef v2_def = v1_def;
    v2_def.version = "2";
    {
        FieldSpec f;
        f.name = "total";
        f.type = kTypeInt64;
        f.required = true;
        v2_def.fields.push_back(std::move(f));
    }
    auto v2 = ActiveType::compile(v2_def, nullptr, schema).value();

    ActiveTypeRegistry reg;
    ASSERT_EQ(reg.size(), 0u);
    ASSERT_FALSE(reg.register_type(nullptr));
    ASSERT_TRUE(reg.register_type(v1));
    ASSERT_TRUE(reg.register_type(v2));
    ASSERT_EQ(reg.size(), 2u);

    auto listed = reg.list_types();
    ASSERT_EQ(listed.size(), 2u);

    ASSERT_EQ(reg.find_by_name_version("demo.Order@1"), v1);
    ASSERT_EQ(reg.find_by_name_version("demo.Order", "2"), v2);
    ASSERT_EQ(reg.find_latest("demo.Order"), v2);
    ASSERT_EQ(reg.find_by_fingerprint(v1->type_fingerprint()), v1);
    ASSERT_EQ(reg.find_by_fingerprint(v2->type_fingerprint()), v2);
    ASSERT_TRUE(reg.find_by_fingerprint(0x123456789ABCDEF0ULL) == nullptr);

    // __fp takes precedence over __type
    {
        lite3cpp::Buffer b(256);
        b.init_object();
        b.set_i64(0, hk("__fp"), static_cast<int64_t>(v1->type_fingerprint()));
        b.set_str(0, hk("__type"), "demo.Order@2");
        ASSERT_EQ(reg.resolve_from_buffer(b.view()), v1);
    }

    // Unknown __fp falls back to __type
    {
        lite3cpp::Buffer b(256);
        b.init_object();
        b.set_i64(0, hk("__fp"), 12345);
        b.set_str(0, hk("__type"), "demo.Order@2");
        ASSERT_EQ(reg.resolve_from_buffer(b.view()), v2);
    }

    // __type with @version resolves exact version
    {
        lite3cpp::Buffer b(256);
        b.init_object();
        b.set_str(0, hk("__type"), "demo.Order@1");
        ASSERT_EQ(reg.resolve_from_buffer(b.view()), v1);
    }

    // __type without @version resolves latest
    {
        lite3cpp::Buffer b(256);
        b.init_object();
        b.set_str(0, hk("__type"), "demo.Order");
        ASSERT_EQ(reg.resolve_from_buffer(b.view()), v2);
    }

    // Untagged & malformed buffers -> nullptr
    {
        lite3cpp::Buffer b(128);
        b.init_object();
        b.set_str(0, hk("id"), "ord-1");
        ASSERT_TRUE(reg.resolve_from_buffer(b.view()) == nullptr);
        ASSERT_TRUE(reg.resolve_from_buffer(lite3cpp::BufferView{}) == nullptr);
    }

    // Unregister v2 -> latest falls back to v1
    ASSERT_TRUE(reg.unregister_type("demo.Order", "2"));
    ASSERT_FALSE(reg.unregister_type("demo.Order", "2"));
    ASSERT_EQ(reg.size(), 1u);
    ASSERT_EQ(reg.find_latest("demo.Order"), v1);
    ASSERT_TRUE(reg.find_by_fingerprint(v2->type_fingerprint()) == nullptr);

    // Clear empties everything
    reg.clear();
    ASSERT_EQ(reg.size(), 0u);
    ASSERT_TRUE(reg.find_latest("demo.Order") == nullptr);
    ASSERT_TRUE(reg.find_by_name_version("demo.Order@1") == nullptr);
}

TEST(active_type_edge_cases_types_ctx_nan_and_mixin_merges) {
    auto schema = default_active_schema();
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    auto make_field = [](std::string name,
                         TypeId type,
                         bool required = false,
                         std::vector<std::string> enums = {},
                         std::optional<int64_t> min_i = std::nullopt,
                         std::optional<int64_t> max_i = std::nullopt,
                         std::optional<double> min_f = std::nullopt,
                         std::optional<double> max_f = std::nullopt) {
        FieldSpec f;
        f.name = std::move(name);
        f.type = type;
        f.required = required;
        f.enum_values = std::move(enums);
        f.min_i64 = min_i;
        f.max_i64 = max_i;
        f.min_f64 = min_f;
        f.max_f64 = max_f;
        return f;
    };

    // 1. All FieldSpec types (Bool, Bytes, Map, List, Any, Float64 with NaN check) + ctx_get
    ActiveTypeDef rich_def;
    rich_def.name = "edge.Rich";
    rich_def.version = "1";
    rich_def.fields.push_back(make_field("flag", kTypeBool, true));
    rich_def.fields.push_back(make_field("blob", kTypeBytes, true));
    rich_def.fields.push_back(make_field("nested", kTypeMap, true));
    rich_def.fields.push_back(make_field("items", kTypeList, true));
    rich_def.fields.push_back(make_field("extra", kTypeAny, false));
    rich_def.fields.push_back(
        make_field("ratio", kTypeFloat64, true, {}, std::nullopt, std::nullopt, 0.0, 1.0));
    rich_def.fields.push_back(make_field("expires_us", kTypeInt64, true, {}, 0));

    // Invariant using ctx_get: get("expires_us") > ctx_get("now_us")
    {
        AstBuilder b;
        NodeId gt = b.node(op("core.cmp.gt"), NodeCategory::Expr)
                        .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                   .attr("path", Value::from_string("expires_us"))
                                   .build())
                        .child(b.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                                   .attr("path", Value::from_string("now_us"))
                                   .build())
                        .build();
        b.add_root(gt);
        rich_def.invariants.emplace_back("not_expired", b.finish());
    }
    // Property using ctx_get: remaining_us := get("expires_us") - ctx_get("now_us")
    {
        AstBuilder b;
        NodeId sub = b.node(op("core.arith.sub"), NodeCategory::Expr)
                         .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                    .attr("path", Value::from_string("expires_us"))
                                    .build())
                         .child(b.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                                    .attr("path", Value::from_string("now_us"))
                                    .build())
                         .build();
        b.add_root(sub);
        rich_def.properties.emplace_back("remaining_us", b.finish());
    }

    auto rich_res = ActiveType::compile(rich_def, nullptr, schema);
    ASSERT_TRUE(rich_res.ok());
    const auto& rich = *rich_res.value();

    auto make_rich_buf = []() {
        lite3cpp::Buffer b(512);
        b.init_object();
        b.set_bool(0, hk("flag"), true);
        const std::array<std::byte, 2> raw = {std::byte{0xAB}, std::byte{0xCD}};
        b.set_bytes(0, hk("blob"), raw);
        const size_t nested = b.set_obj(0, hk("nested"));
        b.set_i64(nested, hk("k"), 1);
        const size_t arr = b.set_arr(0, hk("items"));
        b.arr_append_i64(arr, 7);
        b.set_str(0, hk("extra"), "anything");
        b.set_f64(0, hk("ratio"), 0.5);
        b.set_i64(0, hk("expires_us"), 5000);
        return b;
    };

    lite3cpp::Buffer ctx_ok(128), ctx_late(128);
    ctx_ok.init_object();
    ctx_ok.set_i64(0, hk("now_us"), 1000);
    ctx_late.init_object();
    ctx_late.set_i64(0, hk("now_us"), 6000);

    EvalFrame frame;
    {
        auto b = make_rich_buf();
        ASSERT_TRUE(rich.validate_shape(b.view()).ok);
        ASSERT_TRUE(rich.validate(b.view(), frame, ctx_ok.view()).ok);

        auto pr = rich.eval_property(b.view(), "remaining_us", frame, ctx_ok.view());
        ASSERT_TRUE(pr.ok());
        ASSERT_EQ(pr.value.as_i64(), 4000);

        auto vr_exp = rich.validate(b.view(), frame, ctx_late.view());
        ASSERT_FALSE(vr_exp.ok);
        ASSERT_EQ(vr_exp.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(vr_exp.check_name, "not_expired");
    }

    // NaN float64 rejected by bounded float field
    {
        auto b = make_rich_buf();
        b.set_f64(0, hk("ratio"), std::numeric_limits<double>::quiet_NaN());
        auto sr = rich.validate_shape(b.view());
        ASSERT_FALSE(sr.ok);
        ASSERT_EQ(sr.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(sr.check_name, "ratio");
    }

    // TypeMismatch checks for Bool, Bytes, Map, List
    {
        auto b = make_rich_buf();
        b.set_i64(0, hk("flag"), 1);
        auto sr = rich.validate_shape(b.view());
        ASSERT_FALSE(sr.ok);
        ASSERT_EQ(sr.error, ErrorCode::TypeMismatch);
        ASSERT_EQ(sr.check_name, "flag");
    }
    {
        auto b = make_rich_buf();
        b.set_str(0, hk("blob"), "not_bytes");
        auto sr = rich.validate_shape(b.view());
        ASSERT_FALSE(sr.ok);
        ASSERT_EQ(sr.error, ErrorCode::TypeMismatch);
        ASSERT_EQ(sr.check_name, "blob");
    }
    {
        auto b = make_rich_buf();
        b.set_i64(0, hk("nested"), 99);
        auto sr = rich.validate_shape(b.view());
        ASSERT_FALSE(sr.ok);
        ASSERT_EQ(sr.error, ErrorCode::TypeMismatch);
        ASSERT_EQ(sr.check_name, "nested");
    }
    {
        auto b = make_rich_buf();
        b.set_str(0, hk("items"), "not_list");
        auto sr = rich.validate_shape(b.view());
        ASSERT_FALSE(sr.ok);
        ASSERT_EQ(sr.error, ErrorCode::TypeMismatch);
        ASSERT_EQ(sr.check_name, "items");
    }

    // 2. Numeric bounds on incompatible field types rejected at compile time
    {
        ActiveTypeDef bad;
        bad.name = "edge.BadI64BoundOnStr";
        bad.version = "1";
        bad.fields.push_back(make_field("s", kTypeString, false, {}, 0, 10));
        auto r = ActiveType::compile(bad, nullptr, schema);
        ASSERT_FALSE(r.ok());
        ASSERT_EQ(r.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }
    {
        ActiveTypeDef bad;
        bad.name = "edge.BadI64BoundOnF64";
        bad.version = "1";
        bad.fields.push_back(make_field("x", kTypeFloat64, false, {}, 0, 10));
        auto r = ActiveType::compile(bad, nullptr, schema);
        ASSERT_FALSE(r.ok());
        ASSERT_EQ(r.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }
    {
        ActiveTypeDef bad;
        bad.name = "edge.BadF64BoundOnBool";
        bad.version = "1";
        bad.fields.push_back(
            make_field("b", kTypeBool, false, {}, std::nullopt, std::nullopt, 0.0, 1.0));
        auto r = ActiveType::compile(bad, nullptr, schema);
        ASSERT_FALSE(r.ok());
        ASSERT_EQ(r.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }

    // 3. Multi-root AST rejected
    {
        ActiveTypeDef multi_root;
        multi_root.name = "edge.MultiRoot";
        multi_root.version = "1";
        AstBuilder b;
        NodeId r1 = b.node(op("core.literal.bool"), NodeCategory::Expr)
                        .attr("value", Value::from_bool(true))
                        .build();
        NodeId r2 = b.node(op("core.literal.bool"), NodeCategory::Expr)
                        .attr("value", Value::from_bool(true))
                        .build();
        b.add_root(r1);
        b.add_root(r2);
        multi_root.invariants.emplace_back("two_roots", b.finish());
        auto r = ActiveType::compile(multi_root, nullptr, schema);
        ASSERT_FALSE(r.ok());
        ASSERT_EQ(r.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }

    // 4. Mixin field merge edge cases: kTypeAny tightening, bound tightening, bound conflict, empty enum intersection
    ActiveTypeRegistry reg;
    {
        ActiveTypeDef base_def;
        base_def.name = "merge.Base";
        base_def.version = "1";
        base_def.fields.push_back(make_field("tag", kTypeAny, false, {"a", "b", "c"}));
        base_def.fields.push_back(make_field("count", kTypeInt64, false, {}, 0, 100));
        auto base = ActiveType::compile(base_def, nullptr, schema);
        ASSERT_TRUE(base.ok());
        ASSERT_TRUE(reg.register_type(base.value()));
    }
    // kTypeAny -> kTypeString tightening + narrowed bounds [10, 50]
    {
        ActiveTypeDef sub_def;
        sub_def.name = "merge.Sub";
        sub_def.version = "1";
        sub_def.mixins = {"merge.Base@1"};
        sub_def.fields.push_back(make_field("tag", kTypeString, true, {"b", "c"}));
        sub_def.fields.push_back(make_field("count", kTypeInt64, true, {}, 10, 50));
        auto sub_res = ActiveType::compile(sub_def, &reg, schema);
        ASSERT_TRUE(sub_res.ok());
        const auto& sub = *sub_res.value();

        lite3cpp::Buffer b(256);
        b.init_object();
        b.set_str(0, hk("tag"), "b");
        b.set_i64(0, hk("count"), 25);
        ASSERT_TRUE(sub.validate_shape(b.view()).ok);

        // Narrowed lower bound (5 < 10) fails
        b.set_i64(0, hk("count"), 5);
        ASSERT_EQ(sub.validate_shape(b.view()).error, ErrorCode::DomainValidationFailed);

        // Narrowed upper bound (75 > 50) fails
        b.set_i64(0, hk("count"), 75);
        ASSERT_EQ(sub.validate_shape(b.view()).error, ErrorCode::DomainValidationFailed);

        // Narrowed enum ("a" dropped) fails
        b.set_i64(0, hk("count"), 25);
        b.set_str(0, hk("tag"), "a");
        ASSERT_EQ(sub.validate_shape(b.view()).error, ErrorCode::EnumConstraintViolation);
    }
    // Empty enum intersection rejected
    {
        ActiveTypeDef bad_enum;
        bad_enum.name = "merge.EmptyEnum";
        bad_enum.version = "1";
        bad_enum.mixins = {"merge.Base@1"};
        bad_enum.fields.push_back(make_field("tag", kTypeString, false, {"z"}));
        auto r = ActiveType::compile(bad_enum, &reg, schema);
        ASSERT_FALSE(r.ok());
        ASSERT_EQ(r.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }
    // Incompatible bound merge (min=120 > base max=100) rejected
    {
        ActiveTypeDef bad_bounds;
        bad_bounds.name = "merge.BadBounds";
        bad_bounds.version = "1";
        bad_bounds.mixins = {"merge.Base@1"};
        bad_bounds.fields.push_back(make_field("count", kTypeInt64, false, {}, 120, 200));
        auto r = ActiveType::compile(bad_bounds, &reg, schema);
        ASSERT_FALSE(r.ok());
        ASSERT_EQ(r.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }

    // 5. Missing transitive sibling must NOT bypass cycle detection on subsequent sibling
    {
        ActiveTypeRegistry cyc_reg;
        ActiveTypeDef ghost_def;
        ghost_def.name = "cyc.Ghost";
        ghost_def.version = "1";
        ASSERT_TRUE(cyc_reg.register_type(ActiveType::compile(ghost_def, nullptr, schema).value()));

        ActiveTypeDef a_init;
        a_init.name = "cyc.A";
        a_init.version = "1";
        ASSERT_TRUE(cyc_reg.register_type(ActiveType::compile(a_init, nullptr, schema).value()));

        ActiveTypeDef b_def;
        b_def.name = "cyc.B";
        b_def.version = "1";
        b_def.mixins = {"cyc.Ghost@1", "cyc.A@1"};
        ASSERT_TRUE(cyc_reg.register_type(ActiveType::compile(b_def, &cyc_reg, schema).value()));

        // Remove cyc.Ghost@1 so first transitive sibling of cyc.B@1 is missing
        ASSERT_TRUE(cyc_reg.unregister_type("cyc.Ghost", "1"));

        // Recompiling cyc.A@1 with mixin cyc.B@1 must STILL detect cyc.A@1 -> cyc.B@1 -> cyc.A@1!
        ActiveTypeDef a_cyc;
        a_cyc.name = "cyc.A";
        a_cyc.version = "1";
        a_cyc.mixins = {"cyc.B@1"};
        auto r = ActiveType::compile(a_cyc, &cyc_reg, schema);
        ASSERT_FALSE(r.ok());
        ASSERT_EQ(r.diagnostics()[0].code, ErrorCode::CycleDetected);
    }
}

TEST(active_type_registry_overwrite_version_ordering_and_concurrency) {
    auto schema = default_active_schema();
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    auto compile_simple = [&](std::string name, std::string ver, int64_t max_val) {
        ActiveTypeDef def;
        def.name = std::move(name);
        def.version = std::move(ver);
        FieldSpec f;
        f.name = "v";
        f.type = kTypeInt64;
        f.required = true;
        f.min_i64 = 0;
        f.max_i64 = max_val;
        def.fields.push_back(std::move(f));

        AstBuilder b;
        NodeId gt = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                        .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                   .attr("path", Value::from_string("v"))
                                   .build())
                        .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                   .attr("value", Value::from_i64(0))
                                   .build())
                        .build();
        b.add_root(gt);
        def.invariants.emplace_back("nonneg", b.finish());

        AstBuilder pb;
        NodeId doubled = pb.node(op("core.arith.mul"), NodeCategory::Expr)
                             .child(pb.node(op("lite3.lens.get"), NodeCategory::Expr)
                                        .attr("path", Value::from_string("v"))
                                        .build())
                             .child(pb.node(op("core.literal.i64"), NodeCategory::Expr)
                                        .attr("value", Value::from_i64(2))
                                        .build())
                             .build();
        pb.add_root(doubled);
        def.properties.emplace_back("doubled", pb.finish());

        return ActiveType::compile(def, nullptr, schema).value();
    };

    // 1. Overwrite existing name@version: old fp evicted, latest updated or preserved properly
    {
        ActiveTypeRegistry reg;
        auto v1_old = compile_simple("ver.Item", "1", 10);
        auto v1_new = compile_simple("ver.Item", "1", 20);
        auto v2 = compile_simple("ver.Item", "2", 30);
        ASSERT_NE(v1_old->type_fingerprint(), v1_new->type_fingerprint());

        ASSERT_TRUE(reg.register_type(v1_old));
        ASSERT_EQ(reg.find_by_fingerprint(v1_old->type_fingerprint()), v1_old);
        ASSERT_EQ(reg.find_latest("ver.Item"), v1_old);

        // Overwrite v1 while v1 is latest -> latest becomes v1_new, old fp evicted
        ASSERT_TRUE(reg.register_type(v1_new));
        ASSERT_EQ(reg.size(), 1u);
        ASSERT_TRUE(reg.find_by_fingerprint(v1_old->type_fingerprint()) == nullptr);
        ASSERT_EQ(reg.find_by_fingerprint(v1_new->type_fingerprint()), v1_new);
        ASSERT_EQ(reg.find_latest("ver.Item"), v1_new);

        // Register v2, then overwrite v1 again -> latest MUST remain v2!
        ASSERT_TRUE(reg.register_type(v2));
        ASSERT_EQ(reg.find_latest("ver.Item"), v2);
        ASSERT_TRUE(reg.register_type(v1_old));
        ASSERT_EQ(reg.size(), 2u);
        ASSERT_EQ(reg.find_latest("ver.Item"), v2);
        ASSERT_EQ(reg.find_by_name_version("ver.Item@1"), v1_old);
        ASSERT_TRUE(reg.find_by_fingerprint(v1_new->type_fingerprint()) == nullptr);
    }

    // 2. Multi-digit numeric & mixed numeric/alphanumeric version ordering + strict weak order
    {
        ActiveTypeRegistry reg;
        auto v_alpha = compile_simple("ver.Rel", "alpha", 1);
        auto v_beta = compile_simple("ver.Rel", "beta", 2);
        auto v_1 = compile_simple("ver.Rel", "1", 3);
        auto v_2 = compile_simple("ver.Rel", "2", 4);
        auto v_10 = compile_simple("ver.Rel", "10", 5);

        // Register in deliberately scrambled order
        ASSERT_TRUE(reg.register_type(v_2));
        ASSERT_TRUE(reg.register_type(v_alpha));
        ASSERT_TRUE(reg.register_type(v_10));
        ASSERT_TRUE(reg.register_type(v_1));
        ASSERT_TRUE(reg.register_type(v_beta));

        // Expected strict total order: "alpha" < "beta" < "1" < "2" < "10"
        ASSERT_EQ(reg.find_latest("ver.Rel"), v_10);
        ASSERT_TRUE(reg.unregister_type("ver.Rel", "10"));
        ASSERT_EQ(reg.find_latest("ver.Rel"), v_2);
        ASSERT_TRUE(reg.unregister_type("ver.Rel", "2"));
        ASSERT_EQ(reg.find_latest("ver.Rel"), v_1);
        ASSERT_TRUE(reg.unregister_type("ver.Rel", "1"));
        ASSERT_EQ(reg.find_latest("ver.Rel"), v_beta);
        ASSERT_TRUE(reg.unregister_type("ver.Rel", "beta"));
        ASSERT_EQ(reg.find_latest("ver.Rel"), v_alpha);
        ASSERT_TRUE(reg.unregister_type("ver.Rel", "alpha"));
        ASSERT_TRUE(reg.find_latest("ver.Rel") == nullptr);
    }

    // 3. Multi-threaded ActiveTypeRegistry & concurrent ActiveType::validate / eval_property
    {
        ActiveTypeRegistry reg;
        auto pinned = compile_simple("mt.Pinned", "1", 10000);
        ASSERT_TRUE(reg.register_type(pinned));

        std::vector<std::shared_ptr<const ActiveType>> churn_types;
        for (int i = 0; i < 8; ++i) {
            churn_types.push_back(compile_simple("mt.Churn", std::to_string(i + 1), 100 + i));
        }

        lite3cpp::Buffer pinned_buf(256);
        pinned_buf.init_object();
        pinned_buf.set_i64(0, hk("__fp"), static_cast<int64_t>(pinned->type_fingerprint()));
        pinned_buf.set_i64(0, hk("v"), 42);
        const lite3cpp::BufferView pinned_view = pinned_buf.view();

        std::atomic<bool> failed{false};
        std::vector<std::thread> threads;

        // 2 writer threads churning mt.Churn@1..8
        for (int w = 0; w < 2; ++w) {
            threads.emplace_back([&, w]() {
                for (int iter = 0; iter < 200; ++iter) {
                    const size_t idx = static_cast<size_t>((iter + w * 3) % churn_types.size());
                    reg.register_type(churn_types[idx]);
                    if ((iter & 3) == 0) {
                        reg.unregister_type("mt.Churn", std::to_string(idx + 1));
                    }
                }
            });
        }

        // 4 reader/evaluator threads resolving from registry + validating/evaluating with per-thread EvalFrame
        for (int r = 0; r < 4; ++r) {
            threads.emplace_back([&, r]() {
                EvalFrame local_frame;
                for (int iter = 0; iter < 500; ++iter) {
                    auto resolved = reg.resolve_from_buffer(pinned_view);
                    if (resolved != pinned) {
                        failed.store(true, std::memory_order_relaxed);
                        return;
                    }
                    if (reg.find_by_name_version("mt.Pinned@1") != pinned ||
                        reg.find_by_fingerprint(pinned->type_fingerprint()) != pinned ||
                        reg.find_latest("mt.Pinned") != pinned) {
                        failed.store(true, std::memory_order_relaxed);
                        return;
                    }
                    (void)reg.find_latest("mt.Churn");
                    if ((iter & 31) == 0) {
                        auto all = reg.list_types();
                        if (all.empty() || reg.size() == 0) {
                            failed.store(true, std::memory_order_relaxed);
                            return;
                        }
                    }

                    auto vr = resolved->validate(pinned_view, local_frame);
                    if (!vr.ok) {
                        failed.store(true, std::memory_order_relaxed);
                        return;
                    }
                    auto pr = resolved->eval_property(pinned_view, "doubled", local_frame);
                    if (!pr.ok() || pr.value.as_i64() != 84) {
                        failed.store(true, std::memory_order_relaxed);
                        return;
                    }
                    (void)r;
                }
            });
        }

        for (auto& t : threads) {
            t.join();
        }
        ASSERT_FALSE(failed.load(std::memory_order_relaxed));
    }
}

TEST(active_type_constructor_methods_guards_and_migration) {
    auto schema = default_active_schema();
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    auto lit_str = [&](AstBuilder& b, std::string_view s) {
        return b.node(op("core.literal.str"), NodeCategory::Expr)
            .attr("value", Value::from_string_view(s))
            .build();
    };
    auto lit_i64 = [&](AstBuilder& b, int64_t v) {
        return b.node(op("core.literal.i64"), NodeCategory::Expr)
            .attr("value", Value::from_i64(v))
            .build();
    };
    auto get_p = [&](AstBuilder& b, std::string_view p) {
        return b.node(op("lite3.lens.get"), NodeCategory::Expr)
            .attr("path", Value::from_string_view(p))
            .build();
    };
    auto ctx_get_p = [&](AstBuilder& b, std::string_view p) {
        return b.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
            .attr("path", Value::from_string_view(p))
            .build();
    };
    auto old_get_p = [&](AstBuilder& b, std::string_view p) {
        return b.node(op("lite3.active.old_get"), NodeCategory::Expr)
            .attr("path", Value::from_string_view(p))
            .build();
    };
    auto new_get_p = [&](AstBuilder& b, std::string_view p) {
        return b.node(op("lite3.active.new_get"), NodeCategory::Expr)
            .attr("path", Value::from_string_view(p))
            .build();
    };
    auto prop_p = [&](AstBuilder& b, std::string_view n) {
        return b.node(op("lite3.active.prop"), NodeCategory::Expr)
            .attr("name", Value::from_string_view(n))
            .build();
    };
    auto old_prop_p = [&](AstBuilder& b, std::string_view n) {
        return b.node(op("lite3.active.old_prop"), NodeCategory::Expr)
            .attr("name", Value::from_string_view(n))
            .build();
    };
    auto new_prop_p = [&](AstBuilder& b, std::string_view n) {
        return b.node(op("lite3.active.new_prop"), NodeCategory::Expr)
            .attr("name", Value::from_string_view(n))
            .build();
    };
    auto set_k = [&](AstBuilder& b, std::string_view key, NodeId expr) {
        return b.node(op("lite3.lens.set"), NodeCategory::Stmt)
            .attr("key", Value::from_string_view(key))
            .child(expr)
            .build();
    };
    auto make_field = [](std::string name,
                         TypeId type,
                         bool required = false,
                         std::vector<std::string> enums = {},
                         std::optional<int64_t> min_i = std::nullopt,
                         std::optional<int64_t> max_i = std::nullopt) {
        FieldSpec f;
        f.name = std::move(name);
        f.type = type;
        f.required = required;
        f.enum_values = std::move(enums);
        f.min_i64 = min_i;
        f.max_i64 = max_i;
        return f;
    };

    // ------------------------------------------------------------------------
    // 1. Define lithos.Branch@1 with constructor, properties, invariants,
    //    transition guards, and methods.
    // ------------------------------------------------------------------------
    ActiveTypeDef v1_def;
    v1_def.name = "lithos.Branch";
    v1_def.version = "1";
    v1_def.fields.push_back(make_field("name", kTypeString, true));
    v1_def.fields.push_back(make_field("status", kTypeString, true, {"active", "frozen", "archived"}));
    v1_def.fields.push_back(make_field("worm_until_us", kTypeInt64, true, {}, 0));
    v1_def.fields.push_back(make_field("epoch", kTypeInt64, true, {}, 0));
    v1_def.fields.push_back(make_field("head_oid", kTypeString, true));

    // Property: is_locked := get("worm_until_us") > ctx_get("now_us")
    {
        AstBuilder b;
        NodeId gt = b.node(op("core.cmp.gt"), NodeCategory::Expr)
                        .child(get_p(b, "worm_until_us"))
                        .child(ctx_get_p(b, "now_us"))
                        .build();
        b.add_root(gt);
        v1_def.properties.emplace_back("is_locked", b.finish());
    }

    // Invariant: head_nonempty := get("head_oid") != ""
    {
        AstBuilder b;
        NodeId neq = b.node(op("core.cmp.neq"), NodeCategory::Expr)
                         .child(get_p(b, "head_oid"))
                         .child(lit_str(b, ""))
                         .build();
        b.add_root(neq);
        v1_def.invariants.emplace_back("head_nonempty", b.finish());
    }

    // Guard 1: worm_monotonic := (!old_prop("is_locked")) || (new_get("worm_until_us") >= old_get("worm_until_us"))
    {
        AstBuilder b;
        NodeId not_locked = b.node(op("core.logic.not"), NodeCategory::Expr)
                                .child(old_prop_p(b, "is_locked"))
                                .build();
        NodeId gte = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                         .child(new_get_p(b, "worm_until_us"))
                         .child(old_get_p(b, "worm_until_us"))
                         .build();
        NodeId ok = b.node(op("core.logic.any_of"), NodeCategory::Expr)
                        .child(not_locked)
                        .child(gte)
                        .build();
        b.add_root(ok);
        v1_def.transition_guards.emplace_back("worm_monotonic", b.finish());
    }
    // Guard 2: epoch_monotonic := new_get("epoch") >= old_get("epoch")
    {
        AstBuilder b;
        NodeId gte = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                         .child(new_get_p(b, "epoch"))
                         .child(old_get_p(b, "epoch"))
                         .build();
        b.add_root(gte);
        v1_def.transition_guards.emplace_back("epoch_monotonic", b.finish());
    }
    // Guard 3: freeze_requires_lock := (new_get("status") != "frozen") || new_prop("is_locked")
    {
        AstBuilder b;
        NodeId not_frozen = b.node(op("core.cmp.neq"), NodeCategory::Expr)
                                .child(new_get_p(b, "status"))
                                .child(lit_str(b, "frozen"))
                                .build();
        NodeId ok = b.node(op("core.logic.any_of"), NodeCategory::Expr)
                        .child(not_frozen)
                        .child(new_prop_p(b, "is_locked"))
                        .build();
        b.add_root(ok);
        v1_def.transition_guards.emplace_back("freeze_requires_lock", b.finish());
    }

    // Constructor:
    //   precondition: ctx_get("name") != "" && ctx_get("worm_until_us") >= 0
    //   body: set name, status="active", worm_until_us, epoch=1, head_oid
    {
        ActiveMethodDef ctor;
        {
            AstBuilder b;
            NodeId name_ok = b.node(op("core.cmp.neq"), NodeCategory::Expr)
                                 .child(ctx_get_p(b, "name"))
                                 .child(lit_str(b, ""))
                                 .build();
            NodeId worm_ok = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                                 .child(ctx_get_p(b, "worm_until_us"))
                                 .child(lit_i64(b, 0))
                                 .build();
            NodeId both = b.node(op("core.logic.all_of"), NodeCategory::Expr)
                              .child(name_ok)
                              .child(worm_ok)
                              .build();
            b.add_root(both);
            ctor.precondition = b.finish();
        }
        {
            AstBuilder b;
            NodeId s1 = set_k(b, "name", ctx_get_p(b, "name"));
            NodeId s2 = set_k(b, "status", lit_str(b, "active"));
            NodeId s3 = set_k(b, "worm_until_us", ctx_get_p(b, "worm_until_us"));
            NodeId s4 = set_k(b, "epoch", lit_i64(b, 1));
            NodeId s5 = set_k(b, "head_oid", ctx_get_p(b, "head_oid"));
            NodeId seq = b.node(op("core.control.seq"), NodeCategory::Stmt)
                             .child(s1)
                             .child(s2)
                             .child(s3)
                             .child(s4)
                             .child(s5)
                             .build();
            b.add_root(seq);
            ctor.body = b.finish();
        }
        v1_def.constructor = std::move(ctor);
    }

    // Method: advance_head (explicitly drops __type/__fp via copy_all_except to prove
    // invoke_method re-stamps tags for tagged inputs and keeps untagged inputs untagged!)
    {
        ActiveMethodDef m;
        m.name = "advance_head";
        {
            AstBuilder b;
            NodeId active = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                                .child(get_p(b, "status"))
                                .child(lit_str(b, "active"))
                                .build();
            NodeId head_ok = b.node(op("core.cmp.neq"), NodeCategory::Expr)
                                 .child(ctx_get_p(b, "new_head"))
                                 .child(lit_str(b, ""))
                                 .build();
            NodeId both = b.node(op("core.logic.all_of"), NodeCategory::Expr)
                              .child(active)
                              .child(head_ok)
                              .build();
            b.add_root(both);
            m.precondition = b.finish();
        }
        {
            AstBuilder b;
            ValueListEntries excl;
            excl.push_back(Value::from_string("__type"));
            excl.push_back(Value::from_string("__fp"));
            NodeId cp = b.node(op("lite3.lens.copy_all_except"), NodeCategory::Stmt)
                            .attr("keys", Value::from_list(std::move(excl)))
                            .build();
            NodeId s_head = set_k(b, "head_oid", ctx_get_p(b, "new_head"));
            NodeId inc_ep = b.node(op("core.arith.add"), NodeCategory::Expr)
                                .child(get_p(b, "epoch"))
                                .child(lit_i64(b, 1))
                                .build();
            NodeId s_ep = set_k(b, "epoch", inc_ep);
            NodeId seq = b.node(op("core.control.seq"), NodeCategory::Stmt)
                             .child(cp)
                             .child(s_head)
                             .child(s_ep)
                             .build();
            b.add_root(seq);
            m.body = b.finish();
        }
        v1_def.methods.push_back(std::move(m));
    }

    // Method: set_worm
    {
        ActiveMethodDef m;
        m.name = "set_worm";
        {
            AstBuilder b;
            NodeId nonneg = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                                .child(ctx_get_p(b, "new_worm"))
                                .child(lit_i64(b, 0))
                                .build();
            b.add_root(nonneg);
            m.precondition = b.finish();
        }
        {
            AstBuilder b;
            NodeId cp = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
            NodeId s_worm = set_k(b, "worm_until_us", ctx_get_p(b, "new_worm"));
            NodeId s_ep = set_k(b, "epoch",
                                b.node(op("core.arith.add"), NodeCategory::Expr)
                                    .child(get_p(b, "epoch"))
                                    .child(lit_i64(b, 1))
                                    .build());
            NodeId seq = b.node(op("core.control.seq"), NodeCategory::Stmt)
                             .child(cp)
                             .child(s_worm)
                             .child(s_ep)
                             .build();
            b.add_root(seq);
            m.body = b.finish();
        }
        v1_def.methods.push_back(std::move(m));
    }

    // Method: archive (precondition: !prop("is_locked"))
    {
        ActiveMethodDef m;
        m.name = "archive";
        {
            AstBuilder b;
            NodeId not_locked = b.node(op("core.logic.not"), NodeCategory::Expr)
                                    .child(prop_p(b, "is_locked"))
                                    .build();
            b.add_root(not_locked);
            m.precondition = b.finish();
        }
        {
            AstBuilder b;
            NodeId cp = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
            NodeId s_st = set_k(b, "status", lit_str(b, "archived"));
            NodeId seq = b.node(op("core.control.seq"), NodeCategory::Stmt)
                             .child(cp)
                             .child(s_st)
                             .build();
            b.add_root(seq);
            m.body = b.finish();
        }
        v1_def.methods.push_back(std::move(m));
    }

    // Method: corrupt_head (passes shape, violates head_nonempty invariant)
    {
        ActiveMethodDef m;
        m.name = "corrupt_head";
        AstBuilder b;
        NodeId cp = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId s_head = set_k(b, "head_oid", lit_str(b, ""));
        NodeId seq = b.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(cp)
                         .child(s_head)
                         .build();
        b.add_root(seq);
        m.body = b.finish();
        v1_def.methods.push_back(std::move(m));
    }

    // Method: drop_name (violates validate_shape MissingRequiredAttr)
    {
        ActiveMethodDef m;
        m.name = "drop_name";
        AstBuilder b;
        ValueListEntries excl;
        excl.push_back(Value::from_string("name"));
        NodeId cp = b.node(op("lite3.lens.copy_all_except"), NodeCategory::Stmt)
                        .attr("keys", Value::from_list(std::move(excl)))
                        .build();
        b.add_root(cp);
        m.body = b.finish();
        v1_def.methods.push_back(std::move(m));
    }

    // Method: regress_epoch (valid post-state, violates epoch_monotonic transition guard)
    {
        ActiveMethodDef m;
        m.name = "regress_epoch";
        AstBuilder b;
        NodeId cp = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId s_ep = set_k(b, "epoch",
                            b.node(op("core.arith.sub"), NodeCategory::Expr)
                                .child(get_p(b, "epoch"))
                                .child(lit_i64(b, 1))
                                .build());
        NodeId seq = b.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(cp)
                         .child(s_ep)
                         .build();
        b.add_root(seq);
        m.body = b.finish();
        v1_def.methods.push_back(std::move(m));
    }

    auto v1_res = ActiveType::compile(v1_def, nullptr, schema);
    ASSERT_TRUE(v1_res.ok());
    auto v1 = v1_res.value();

    // ------------------------------------------------------------------------
    // 2. Define lithos.Branch@2 with v1 -> v2 migration
    // ------------------------------------------------------------------------
    ActiveTypeDef v2_def;
    v2_def.name = "lithos.Branch";
    v2_def.version = "2";
    v2_def.fields.push_back(make_field("name", kTypeString, true));
    v2_def.fields.push_back(make_field("status", kTypeString, true, {"active", "frozen", "archived"}));
    v2_def.fields.push_back(make_field("worm_until_us", kTypeInt64, true, {}, 0));
    v2_def.fields.push_back(make_field("epoch", kTypeInt64, true, {}, 0));
    v2_def.fields.push_back(make_field("tip_oid", kTypeString, true));
    v2_def.fields.push_back(make_field("schema_rev", kTypeInt64, true, {}, 2));
    v2_def.fields.push_back(make_field("region", kTypeString, false));
    {
        AstBuilder b;
        NodeId neq = b.node(op("core.cmp.neq"), NodeCategory::Expr)
                         .child(get_p(b, "tip_oid"))
                         .child(lit_str(b, ""))
                         .build();
        b.add_root(neq);
        v2_def.invariants.emplace_back("tip_nonempty", b.finish());
    }
    // Migration from "1": rename head_oid -> tip_oid, set schema_rev = 2, default region from ctx
    {
        AstBuilder b;
        ValueListEntries excl;
        excl.push_back(Value::from_string("head_oid"));
        NodeId cp_exc = b.node(op("lite3.lens.copy_all_except"), NodeCategory::Stmt)
                            .attr("keys", Value::from_list(std::move(excl)))
                            .build();
        NodeId cp_tip = b.node(op("lite3.lens.copy_field"), NodeCategory::Stmt)
                            .attr("src", Value::from_string("head_oid"))
                            .attr("dst", Value::from_string("tip_oid"))
                            .build();
        NodeId s_rev = set_k(b, "schema_rev", lit_i64(b, 2));
        NodeId s_reg = b.node(op("lite3.lens.set_if_missing"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("region"))
                           .child(ctx_get_p(b, "default_region"))
                           .build();
        NodeId seq = b.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(cp_exc)
                         .child(cp_tip)
                         .child(s_rev)
                         .child(s_reg)
                         .build();
        b.add_root(seq);
        v2_def.migrations.emplace_back("1", b.finish());
    }
    // Broken migration from "0.9": omits schema_rev -> fails post-migration validate
    {
        AstBuilder b;
        NodeId cp = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        b.add_root(cp);
        v2_def.migrations.emplace_back("0.9", b.finish());
    }

    auto v2_res = ActiveType::compile(v2_def, nullptr, schema);
    ASSERT_TRUE(v2_res.ok());
    auto v2 = v2_res.value();

    ActiveTypeRegistry reg;
    ASSERT_TRUE(reg.register_type(v1));
    ASSERT_TRUE(reg.register_type(v2));

    EvalFrame frame;

    // ------------------------------------------------------------------------
    // 3. Test create_object
    // ------------------------------------------------------------------------
    lite3cpp::Buffer args(256);
    args.init_object();
    args.set_str(0, hk("name"), "main");
    args.set_i64(0, hk("worm_until_us"), 5000);
    args.set_str(0, hk("head_oid"), "oid-001");

    // 3a. stamp_type_tags = true
    lite3cpp::Buffer obj_tagged(512);
    {
        auto cr = v1->create_object(obj_tagged, frame, args.view(), true);
        ASSERT_TRUE(cr.ok);
        ASSERT_EQ(cr.error, ErrorCode::Ok);
        ASSERT_EQ(*obj_tagged.try_get_str(0, hk("name")), "main");
        ASSERT_EQ(*obj_tagged.try_get_str(0, hk("status")), "active");
        ASSERT_EQ(*obj_tagged.try_get_i64(0, hk("worm_until_us")), 5000);
        ASSERT_EQ(*obj_tagged.try_get_i64(0, hk("epoch")), 1);
        ASSERT_EQ(*obj_tagged.try_get_str(0, hk("head_oid")), "oid-001");
        ASSERT_EQ(*obj_tagged.try_get_str(0, hk("__type")), "lithos.Branch@1");
        ASSERT_EQ(*obj_tagged.try_get_i64(0, hk("__fp")), static_cast<int64_t>(v1->type_fingerprint()));
        ASSERT_EQ(reg.resolve_from_buffer(obj_tagged.view()), v1);
    }

    // 3b. stamp_type_tags = false
    lite3cpp::Buffer obj_untagged(512);
    {
        auto cr = v1->create_object(obj_untagged, frame, args.view(), false);
        ASSERT_TRUE(cr.ok);
        ASSERT_EQ(*obj_untagged.try_get_str(0, hk("name")), "main");
        ASSERT_EQ(obj_untagged.get_type_noexcept(0, hk("__type")), lite3cpp::Type::Invalid);
        ASSERT_EQ(obj_untagged.get_type_noexcept(0, hk("__fp")), lite3cpp::Type::Invalid);
    }

    // 3c. Constructor precondition failure clears pre-populated out
    {
        lite3cpp::Buffer bad_args(256);
        bad_args.init_object();
        bad_args.set_str(0, hk("name"), "");
        bad_args.set_i64(0, hk("worm_until_us"), 5000);
        bad_args.set_str(0, hk("head_oid"), "oid-001");

        lite3cpp::Buffer stale_out(256);
        stale_out.init_object();
        stale_out.set_str(0, hk("stale"), "should_be_cleared");
        auto cr = v1->create_object(stale_out, frame, bad_args.view(), true);
        ASSERT_FALSE(cr.ok);
        ASSERT_EQ(cr.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(cr.check_name, "$constructor");
        ASSERT_EQ(stale_out.size(), 0u);
    }

    // 3d. Constructor post-state invariant failure (empty head_oid) clears out
    {
        lite3cpp::Buffer bad_head_args(256);
        bad_head_args.init_object();
        bad_head_args.set_str(0, hk("name"), "main");
        bad_head_args.set_i64(0, hk("worm_until_us"), 5000);
        bad_head_args.set_str(0, hk("head_oid"), "");

        lite3cpp::Buffer stale_out(256);
        stale_out.init_object();
        stale_out.set_str(0, hk("stale"), "should_be_cleared");
        auto cr = v1->create_object(stale_out, frame, bad_head_args.view(), true);
        ASSERT_FALSE(cr.ok);
        ASSERT_EQ(cr.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(cr.check_name, "head_nonempty");
        ASSERT_EQ(stale_out.size(), 0u);
    }

    // 3e. Constructor aliasing rejection preserves args buffer intact
    {
        auto cr = v1->create_object(args, frame, args.view(), true);
        ASSERT_FALSE(cr.ok);
        ASSERT_EQ(cr.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(*args.try_get_str(0, hk("name")), "main");
        ASSERT_EQ(*args.try_get_str(0, hk("head_oid")), "oid-001");
    }

    // 3f. Malformed non-empty args_ctx clears out with WireDecodeError
    {
        const std::array<uint8_t, 4> bad_bytes = {1, 2, 3, 4};
        lite3cpp::Buffer out(128);
        out.init_object();
        out.set_i64(0, hk("x"), 1);
        auto cr = v1->create_object(out, frame, lite3cpp::BufferView(bad_bytes.data(), bad_bytes.size()), true);
        ASSERT_FALSE(cr.ok);
        ASSERT_EQ(cr.error, ErrorCode::WireDecodeError);
        ASSERT_EQ(out.size(), 0u);
    }

    // 3g. Type without constructor: empty-field type succeeds, required-field type fails closed
    {
        ActiveTypeDef empty_def;
        empty_def.name = "demo.Empty";
        empty_def.version = "1";
        auto empty_type = ActiveType::compile(empty_def, nullptr, schema).value();
        lite3cpp::Buffer out(128);
        auto cr = empty_type->create_object(out, frame, {}, true);
        ASSERT_TRUE(cr.ok);
        ASSERT_EQ(*out.try_get_str(0, hk("__type")), "demo.Empty@1");
        ASSERT_EQ(*out.try_get_i64(0, hk("__fp")), static_cast<int64_t>(empty_type->type_fingerprint()));

        ActiveTypeDef req_def;
        req_def.name = "demo.NeedsField";
        req_def.version = "1";
        req_def.fields.push_back(make_field("id", kTypeString, true));
        auto req_type = ActiveType::compile(req_def, nullptr, schema).value();
        auto cr2 = req_type->create_object(out, frame, {}, true);
        ASSERT_FALSE(cr2.ok);
        ASSERT_EQ(cr2.error, ErrorCode::MissingRequiredAttr);
        ASSERT_EQ(cr2.check_name, "id");
        ASSERT_EQ(out.size(), 0u);
    }

    // ------------------------------------------------------------------------
    // 4. Test can_transition (old_get, new_get, old_prop, new_prop, ctx_get)
    // ------------------------------------------------------------------------
    lite3cpp::Buffer ctx_t1000(128), ctx_t9000(128);
    ctx_t1000.init_object();
    ctx_t1000.set_i64(0, hk("now_us"), 1000);
    ctx_t9000.init_object();
    ctx_t9000.set_i64(0, hk("now_us"), 9000);

    {
        lite3cpp::Buffer next_ok(512);
        next_ok.init_object();
        next_ok.set_str(0, hk("name"), "main");
        next_ok.set_str(0, hk("status"), "frozen");
        next_ok.set_i64(0, hk("worm_until_us"), 6000);
        next_ok.set_i64(0, hk("epoch"), 2);
        next_ok.set_str(0, hk("head_oid"), "oid-002");

        // Locked at t=1000, WORM extended 5000->6000, epoch 1->2, frozen while new is_locked==true -> ok
        ASSERT_TRUE(v1->can_transition(obj_tagged.view(), next_ok.view(), frame, ctx_t1000.view()).ok);

        // At t=9000, new_prop("is_locked") is false (6000 <= 9000), so status=="frozen" violates freeze_requires_lock
        auto gr_freeze = v1->can_transition(obj_tagged.view(), next_ok.view(), frame, ctx_t9000.view());
        ASSERT_FALSE(gr_freeze.ok);
        ASSERT_EQ(gr_freeze.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(gr_freeze.check_name, "freeze_requires_lock");

        // Shortening WORM 5000->4000 while locked (t=1000) violates worm_monotonic
        next_ok.set_str(0, hk("status"), "active");
        next_ok.set_i64(0, hk("worm_until_us"), 4000);
        auto gr_worm = v1->can_transition(obj_tagged.view(), next_ok.view(), frame, ctx_t1000.view());
        ASSERT_FALSE(gr_worm.ok);
        ASSERT_EQ(gr_worm.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(gr_worm.check_name, "worm_monotonic");

        // Shortening WORM 5000->4000 when unlocked (t=9000) succeeds
        ASSERT_TRUE(v1->can_transition(obj_tagged.view(), next_ok.view(), frame, ctx_t9000.view()).ok);

        // Regressing epoch 1->0 violates epoch_monotonic
        next_ok.set_i64(0, hk("worm_until_us"), 5000);
        next_ok.set_i64(0, hk("epoch"), 0);
        auto gr_ep = v1->can_transition(obj_tagged.view(), next_ok.view(), frame, ctx_t1000.view());
        ASSERT_FALSE(gr_ep.ok);
        ASSERT_EQ(gr_ep.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(gr_ep.check_name, "epoch_monotonic");

        // Malformed views / ctx fail closed with WireDecodeError
        const std::array<uint8_t, 4> tiny = {1, 2, 3, 4};
        lite3cpp::BufferView bad(tiny.data(), tiny.size());
        ASSERT_EQ(v1->can_transition(bad, next_ok.view(), frame).error, ErrorCode::WireDecodeError);
        ASSERT_EQ(v1->can_transition(obj_tagged.view(), bad, frame).error, ErrorCode::WireDecodeError);
        ASSERT_EQ(v1->can_transition(obj_tagged.view(), next_ok.view(), frame, bad).error, ErrorCode::WireDecodeError);
    }

    // ------------------------------------------------------------------------
    // 5. Test invoke_method
    // ------------------------------------------------------------------------
    lite3cpp::Buffer adv_ctx(128);
    adv_ctx.init_object();
    adv_ctx.set_str(0, hk("new_head"), "oid-002");
    adv_ctx.set_i64(0, hk("now_us"), 1000);

    // 5a. Success on tagged buffer preserves/re-stamps __type and __fp
    lite3cpp::Buffer next_tagged(512);
    {
        auto ir = v1->invoke_method(obj_tagged.view(), "advance_head", next_tagged, frame, adv_ctx.view());
        ASSERT_TRUE(ir.ok);
        ASSERT_EQ(*next_tagged.try_get_str(0, hk("head_oid")), "oid-002");
        ASSERT_EQ(*next_tagged.try_get_i64(0, hk("epoch")), 2);
        ASSERT_EQ(*next_tagged.try_get_str(0, hk("__type")), "lithos.Branch@1");
        ASSERT_EQ(*next_tagged.try_get_i64(0, hk("__fp")), static_cast<int64_t>(v1->type_fingerprint()));
    }

    // 5b. Success on untagged buffer does NOT inject __type or __fp
    lite3cpp::Buffer next_untagged(512);
    {
        auto ir = v1->invoke_method(obj_untagged.view(), "advance_head", next_untagged, frame, adv_ctx.view());
        ASSERT_TRUE(ir.ok);
        ASSERT_EQ(*next_untagged.try_get_str(0, hk("head_oid")), "oid-002");
        ASSERT_EQ(*next_untagged.try_get_i64(0, hk("epoch")), 2);
        ASSERT_EQ(next_untagged.get_type_noexcept(0, hk("__type")), lite3cpp::Type::Invalid);
        ASSERT_EQ(next_untagged.get_type_noexcept(0, hk("__fp")), lite3cpp::Type::Invalid);
    }

    // 5c. Unknown method -> UnknownOp, clears out
    {
        lite3cpp::Buffer out(256);
        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        auto ir = v1->invoke_method(obj_tagged.view(), "does_not_exist", out, frame, adv_ctx.view());
        ASSERT_FALSE(ir.ok);
        ASSERT_EQ(ir.error, ErrorCode::UnknownOp);
        ASSERT_EQ(ir.check_name, "does_not_exist");
        ASSERT_EQ(out.size(), 0u);
    }

    // 5d. Precondition failure (archive while locked) -> DomainValidationFailed, clears out
    {
        lite3cpp::Buffer out(256);
        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        auto ir = v1->invoke_method(obj_tagged.view(), "archive", out, frame, ctx_t1000.view());
        ASSERT_FALSE(ir.ok);
        ASSERT_EQ(ir.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(ir.check_name, "archive");
        ASSERT_EQ(out.size(), 0u);

        // Same method succeeds when unlocked (t=9000)
        auto ir2 = v1->invoke_method(obj_tagged.view(), "archive", out, frame, ctx_t9000.view());
        ASSERT_TRUE(ir2.ok);
        ASSERT_EQ(*out.try_get_str(0, hk("status")), "archived");
    }

    // 5e. Post-state shape failure (drop_name) -> MissingRequiredAttr, clears out
    {
        lite3cpp::Buffer out(256);
        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        auto ir = v1->invoke_method(obj_tagged.view(), "drop_name", out, frame, ctx_t1000.view());
        ASSERT_FALSE(ir.ok);
        ASSERT_EQ(ir.error, ErrorCode::MissingRequiredAttr);
        ASSERT_EQ(ir.check_name, "name");
        ASSERT_EQ(out.size(), 0u);
    }

    // 5f. Post-state invariant failure (corrupt_head) -> DomainValidationFailed, clears out
    {
        lite3cpp::Buffer out(256);
        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        auto ir = v1->invoke_method(obj_tagged.view(), "corrupt_head", out, frame, ctx_t1000.view());
        ASSERT_FALSE(ir.ok);
        ASSERT_EQ(ir.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(ir.check_name, "head_nonempty");
        ASSERT_EQ(out.size(), 0u);
    }

    // 5g. Transition guard failure via method (set_worm shortening while locked, and regress_epoch) -> clears out
    {
        lite3cpp::Buffer worm_ctx(128);
        worm_ctx.init_object();
        worm_ctx.set_i64(0, hk("new_worm"), 3000);
        worm_ctx.set_i64(0, hk("now_us"), 1000);
        lite3cpp::Buffer out(256);
        out.init_object();
        out.set_i64(0, hk("stale"), 1);

        auto ir = v1->invoke_method(obj_tagged.view(), "set_worm", out, frame, worm_ctx.view());
        ASSERT_FALSE(ir.ok);
        ASSERT_EQ(ir.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(ir.check_name, "worm_monotonic");
        ASSERT_EQ(out.size(), 0u);

        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        auto ir2 = v1->invoke_method(obj_tagged.view(), "regress_epoch", out, frame, ctx_t1000.view());
        ASSERT_FALSE(ir2.ok);
        ASSERT_EQ(ir2.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(ir2.check_name, "epoch_monotonic");
        ASSERT_EQ(out.size(), 0u);
    }

    // 5h. Aliasing rejection (old_view or ctx overlapping out) preserves input buffer intact!
    {
        auto ir_alias_old = v1->invoke_method(obj_tagged.view(), "advance_head", obj_tagged, frame, adv_ctx.view());
        ASSERT_FALSE(ir_alias_old.ok);
        ASSERT_EQ(ir_alias_old.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(ir_alias_old.check_name, "advance_head");
        // obj_tagged must remain intact
        ASSERT_EQ(*obj_tagged.try_get_str(0, hk("head_oid")), "oid-001");
        ASSERT_EQ(*obj_tagged.try_get_i64(0, hk("epoch")), 1);

        auto ir_alias_ctx = v1->invoke_method(obj_tagged.view(), "advance_head", adv_ctx, frame, adv_ctx.view());
        ASSERT_FALSE(ir_alias_ctx.ok);
        ASSERT_EQ(ir_alias_ctx.error, ErrorCode::DomainValidationFailed);
        // adv_ctx must remain intact
        ASSERT_EQ(*adv_ctx.try_get_str(0, hk("new_head")), "oid-002");
    }

    // 5i. Non-bool precondition / guard and VM error in body fail closed
    {
        ActiveTypeDef err_def;
        err_def.name = "demo.Errors";
        err_def.version = "1";
        {
            AstBuilder b;
            b.add_root(lit_i64(b, 7));
            err_def.transition_guards.emplace_back("nonbool_guard", b.finish());
        }
        {
            ActiveMethodDef m;
            m.name = "bad_pre";
            AstBuilder pb;
            pb.add_root(lit_str(pb, "not_bool"));
            m.precondition = pb.finish();
            AstBuilder bb;
            bb.add_root(bb.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build());
            m.body = bb.finish();
            err_def.methods.push_back(std::move(m));
        }
        {
            ActiveMethodDef m;
            m.name = "div_zero";
            AstBuilder bb;
            NodeId dz = bb.node(op("core.arith.div"), NodeCategory::Expr)
                            .child(get_p(bb, "a"))
                            .child(get_p(bb, "denom"))
                            .build();
            bb.add_root(set_k(bb, "x", dz));
            m.body = bb.finish();
            err_def.methods.push_back(std::move(m));
        }
        auto err_type = ActiveType::compile(err_def, nullptr, schema).value();
        lite3cpp::Buffer in(128), out(128);
        in.init_object();
        in.set_i64(0, hk("a"), 10);
        in.set_i64(0, hk("denom"), 0);

        auto gr_nb = err_type->can_transition(in.view(), in.view(), frame);
        ASSERT_FALSE(gr_nb.ok);
        ASSERT_EQ(gr_nb.error, ErrorCode::TypeMismatch);
        ASSERT_EQ(gr_nb.check_name, "nonbool_guard");

        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        auto ir_pre = err_type->invoke_method(in.view(), "bad_pre", out, frame);
        ASSERT_FALSE(ir_pre.ok);
        ASSERT_EQ(ir_pre.error, ErrorCode::TypeMismatch);
        ASSERT_EQ(ir_pre.check_name, "bad_pre");
        ASSERT_EQ(out.size(), 0u);

        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        auto ir_dz = err_type->invoke_method(in.view(), "div_zero", out, frame);
        ASSERT_FALSE(ir_dz.ok);
        ASSERT_EQ(ir_dz.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(ir_dz.check_name, "div_zero");
        ASSERT_EQ(out.size(), 0u);
    }

    // ------------------------------------------------------------------------
    // 6. Test v1 -> v2 migrate
    // ------------------------------------------------------------------------
    lite3cpp::Buffer mig_ctx(128);
    mig_ctx.init_object();
    mig_ctx.set_str(0, hk("default_region"), "us-east-1");

    // 6a. Tagged v1 -> v2 updates __type and __fp to v2
    {
        lite3cpp::Buffer out_v2(512);
        auto mr = v2->migrate(next_tagged.view(), "1", out_v2, frame, mig_ctx.view());
        ASSERT_TRUE(mr.ok);
        ASSERT_EQ(*out_v2.try_get_str(0, hk("name")), "main");
        ASSERT_EQ(*out_v2.try_get_str(0, hk("tip_oid")), "oid-002");
        ASSERT_EQ(out_v2.get_type_noexcept(0, hk("head_oid")), lite3cpp::Type::Invalid);
        ASSERT_EQ(*out_v2.try_get_i64(0, hk("schema_rev")), 2);
        ASSERT_EQ(*out_v2.try_get_str(0, hk("region")), "us-east-1");
        ASSERT_EQ(*out_v2.try_get_str(0, hk("__type")), "lithos.Branch@2");
        ASSERT_EQ(*out_v2.try_get_i64(0, hk("__fp")), static_cast<int64_t>(v2->type_fingerprint()));
        ASSERT_EQ(reg.resolve_from_buffer(out_v2.view()), v2);
    }

    // 6b. Untagged v1 -> v2 stays untagged
    {
        lite3cpp::Buffer out_v2(512);
        auto mr = v2->migrate(next_untagged.view(), "1", out_v2, frame, mig_ctx.view());
        ASSERT_TRUE(mr.ok);
        ASSERT_EQ(*out_v2.try_get_str(0, hk("tip_oid")), "oid-002");
        ASSERT_EQ(*out_v2.try_get_i64(0, hk("schema_rev")), 2);
        ASSERT_EQ(out_v2.get_type_noexcept(0, hk("__type")), lite3cpp::Type::Invalid);
        ASSERT_EQ(out_v2.get_type_noexcept(0, hk("__fp")), lite3cpp::Type::Invalid);
    }

    // 6c. Missing from_version -> UnknownOp, clears out
    {
        lite3cpp::Buffer out(256);
        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        auto mr = v2->migrate(next_tagged.view(), "99", out, frame, mig_ctx.view());
        ASSERT_FALSE(mr.ok);
        ASSERT_EQ(mr.error, ErrorCode::UnknownOp);
        ASSERT_EQ(mr.check_name, "99");
        ASSERT_EQ(out.size(), 0u);
    }

    // 6d. Post-migration validation failure (0.9 omits schema_rev & tip_oid) -> clears out
    {
        lite3cpp::Buffer out(256);
        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        auto mr = v2->migrate(next_tagged.view(), "0.9", out, frame, mig_ctx.view());
        ASSERT_FALSE(mr.ok);
        ASSERT_EQ(mr.error, ErrorCode::MissingRequiredAttr);
        ASSERT_EQ(out.size(), 0u);
    }

    // 6e. Migration aliasing rejection preserves input buffer intact
    {
        auto mr_alias = v2->migrate(next_tagged.view(), "1", next_tagged, frame, mig_ctx.view());
        ASSERT_FALSE(mr_alias.ok);
        ASSERT_EQ(mr_alias.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(*next_tagged.try_get_str(0, hk("head_oid")), "oid-002");
        ASSERT_EQ(*next_tagged.try_get_str(0, hk("__type")), "lithos.Branch@1");

        auto mr_alias_ctx = v2->migrate(next_tagged.view(), "1", mig_ctx, frame, mig_ctx.view());
        ASSERT_FALSE(mr_alias_ctx.ok);
        ASSERT_EQ(mr_alias_ctx.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(*mig_ctx.try_get_str(0, hk("default_region")), "us-east-1");
    }

    // 6f. Partial type tag (only __type or only __fp) -> invoke_method & migrate stamp BOTH tags
    {
        lite3cpp::Buffer only_type(512);
        ASSERT_TRUE(v1->create_object(only_type, frame, args.view(), false).ok);
        only_type.set_str(0, hk("__type"), "lithos.Branch@1");

        lite3cpp::Buffer out_m(512);
        ASSERT_TRUE(v1->invoke_method(only_type.view(), "advance_head", out_m, frame, adv_ctx.view()).ok);
        ASSERT_EQ(*out_m.try_get_str(0, hk("__type")), "lithos.Branch@1");
        ASSERT_EQ(*out_m.try_get_i64(0, hk("__fp")), static_cast<int64_t>(v1->type_fingerprint()));

        lite3cpp::Buffer only_fp(512);
        ASSERT_TRUE(v1->create_object(only_fp, frame, args.view(), false).ok);
        only_fp.set_i64(0, hk("__fp"), static_cast<int64_t>(v1->type_fingerprint()));

        lite3cpp::Buffer out_v2(512);
        ASSERT_TRUE(v2->migrate(only_fp.view(), "1", out_v2, frame, mig_ctx.view()).ok);
        ASSERT_EQ(*out_v2.try_get_str(0, hk("__type")), "lithos.Branch@2");
        ASSERT_EQ(*out_v2.try_get_i64(0, hk("__fp")), static_cast<int64_t>(v2->type_fingerprint()));
    }

    // 6g. Post-migration invariant failure (tip_oid == "") and malformed views clear out
    {
        lite3cpp::Buffer bad_v1(256);
        bad_v1.init_object();
        bad_v1.set_str(0, hk("name"), "main");
        bad_v1.set_str(0, hk("status"), "active");
        bad_v1.set_i64(0, hk("worm_until_us"), 0);
        bad_v1.set_i64(0, hk("epoch"), 1);
        bad_v1.set_str(0, hk("head_oid"), "");

        lite3cpp::Buffer out(256);
        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        auto mr = v2->migrate(bad_v1.view(), "1", out, frame, mig_ctx.view());
        ASSERT_FALSE(mr.ok);
        ASSERT_EQ(mr.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(mr.check_name, "tip_nonempty");
        ASSERT_EQ(out.size(), 0u);

        const std::array<uint8_t, 4> tiny = {1, 2, 3, 4};
        lite3cpp::BufferView bad(tiny.data(), tiny.size());

        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        ASSERT_EQ(v1->invoke_method(bad, "advance_head", out, frame).error, ErrorCode::WireDecodeError);
        ASSERT_EQ(out.size(), 0u);

        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        ASSERT_EQ(v1->invoke_method(obj_tagged.view(), "advance_head", out, frame, bad).error,
                  ErrorCode::WireDecodeError);
        ASSERT_EQ(out.size(), 0u);

        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        ASSERT_EQ(v2->migrate(bad, "1", out, frame).error, ErrorCode::WireDecodeError);
        ASSERT_EQ(out.size(), 0u);

        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        ASSERT_EQ(v2->migrate(next_tagged.view(), "1", out, frame, bad).error, ErrorCode::WireDecodeError);
        ASSERT_EQ(out.size(), 0u);
    }

    // 6h. Non-bool constructor precondition fails closed with TypeMismatch and clears out
    {
        ActiveTypeDef bad_ctor_def;
        bad_ctor_def.name = "demo.BadCtor";
        bad_ctor_def.version = "1";
        ActiveMethodDef ctor;
        ctor.name = "init";
        {
            AstBuilder b;
            b.add_root(lit_i64(b, 123));
            ctor.precondition = b.finish();
        }
        {
            AstBuilder b;
            b.add_root(set_k(b, "x", lit_i64(b, 1)));
            ctor.body = b.finish();
        }
        bad_ctor_def.constructor = std::move(ctor);
        auto bad_ctor = ActiveType::compile(bad_ctor_def, nullptr, schema).value();

        lite3cpp::Buffer out(128);
        out.init_object();
        out.set_i64(0, hk("stale"), 1);
        auto cr = bad_ctor->create_object(out, frame, {}, true);
        ASSERT_FALSE(cr.ok);
        ASSERT_EQ(cr.error, ErrorCode::TypeMismatch);
        ASSERT_EQ(cr.check_name, "init");
        ASSERT_EQ(out.size(), 0u);
    }
}

TEST(active_type_json_and_lite3_codec_roundtrip) {
    auto schema = default_active_schema();
    ASSERT_TRUE(schema != nullptr);
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    auto lit_i64 = [&](AstBuilder& b, int64_t v) {
        return b.node(op("core.literal.i64"), NodeCategory::Expr)
            .attr("value", Value::from_i64(v))
            .build();
    };
    auto lit_str = [&](AstBuilder& b, std::string_view s) {
        return b.node(op("core.literal.str"), NodeCategory::Expr)
            .attr("value", Value::from_string(std::string(s)))
            .build();
    };
    auto lit_bool = [&](AstBuilder& b, bool v) {
        return b.node(op("core.literal.bool"), NodeCategory::Expr)
            .attr("value", Value::from_bool(v))
            .build();
    };
    auto get_p = [&](AstBuilder& b, std::string_view p) {
        return b.node(op("lite3.lens.get"), NodeCategory::Expr)
            .attr("path", Value::from_string(std::string(p)))
            .build();
    };
    auto ctx_get_p = [&](AstBuilder& b, std::string_view p) {
        return b.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
            .attr("path", Value::from_string(std::string(p)))
            .build();
    };
    auto set_k = [&](AstBuilder& b, std::string_view k, NodeId val) {
        return b.node(op("lite3.lens.set"), NodeCategory::Stmt)
            .attr("key", Value::from_string(std::string(k)))
            .child(val)
            .build();
    };

    // 1. Define a base mixin type (Audited@1) to verify mixin flattening roundtrip
    ActiveTypeDef mixin_def;
    mixin_def.name = "common.Audited";
    mixin_def.version = "1";
    mixin_def.description = "Audit mixin";
    {
        FieldSpec f;
        f.name = "epoch";
        f.type = kTypeInt64;
        f.required = true;
        f.min_i64 = 0;
        f.max_i64 = 1000000;
        mixin_def.fields.push_back(std::move(f));
    }
    {
        AstBuilder b;
        NodeId gte = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                         .child(b.node(op("lite3.active.new_get"), NodeCategory::Expr)
                                    .attr("path", Value::from_string("epoch"))
                                    .build())
                         .child(b.node(op("lite3.active.old_get"), NodeCategory::Expr)
                                    .attr("path", Value::from_string("epoch"))
                                    .build())
                         .build();
        b.add_root(gte);
        mixin_def.transition_guards.emplace_back("epoch_monotonic", b.finish());
    }

    auto mixin_res = ActiveType::compile(mixin_def, nullptr, schema);
    ASSERT_TRUE(mixin_res.ok());
    ActiveTypeRegistry mixin_reg;
    ASSERT_TRUE(mixin_reg.register_type(mixin_res.value()));

    // 2. Define a comprehensive ActiveTypeDef covering all 8 field types, dotted path,
    //    enum, min/max, invariants, properties, guards, constructor, methods, migrations,
    //    special JSON escape chars in description, AND mixin composition.
    ActiveTypeDef full_def;
    full_def.name = "clinical.Study";
    full_def.version = "2";
    full_def.description = "Study \"Alpha\" \\ line1\nline2\tend";
    full_def.mixins.push_back("common.Audited@1");

    // All 8 field types + dotted path
    {
        FieldSpec f;
        f.name = "status";
        f.type = kTypeString;
        f.required = true;
        f.enum_values = {"draft", "active", "closed"};
        full_def.fields.push_back(std::move(f));
    }
    {
        FieldSpec f;
        f.name = "score";
        f.type = kTypeFloat64;
        f.required = true;
        f.min_f64 = 0.0;
        f.max_f64 = 100.5;
        full_def.fields.push_back(std::move(f));
    }
    {
        FieldSpec f;
        f.name = "enrolled";
        f.type = kTypeBool;
        f.required = true;
        full_def.fields.push_back(std::move(f));
    }
    {
        FieldSpec f;
        f.name = "digest";
        f.type = kTypeBytes;
        f.required = false;
        full_def.fields.push_back(std::move(f));
    }
    {
        FieldSpec f;
        f.name = "tags";
        f.type = kTypeList;
        f.required = false;
        full_def.fields.push_back(std::move(f));
    }
    {
        FieldSpec f;
        f.name = "meta";
        f.type = kTypeMap;
        f.required = false;
        full_def.fields.push_back(std::move(f));
    }
    {
        FieldSpec f;
        f.name = "meta.region";
        f.type = kTypeString;
        f.required = false;
        full_def.fields.push_back(std::move(f));
    }
    {
        FieldSpec f;
        f.name = "extra";
        f.type = kTypeAny;
        f.required = false;
        full_def.fields.push_back(std::move(f));
    }

    // Property: is_active := status == "active"
    {
        AstBuilder b;
        NodeId eq = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                        .child(get_p(b, "status"))
                        .child(lit_str(b, "active"))
                        .build();
        b.add_root(eq);
        full_def.properties.emplace_back("is_active", b.finish());
    }

    // Invariant: active_requires_enrolled := (!prop("is_active")) || enrolled
    {
        AstBuilder b;
        NodeId p = b.node(op("lite3.active.prop"), NodeCategory::Expr)
                       .attr("name", Value::from_string("is_active"))
                       .build();
        NodeId not_p = b.node(op("core.logic.not"), NodeCategory::Expr).child(p).build();
        NodeId any = b.node(op("core.logic.any_of"), NodeCategory::Expr)
                         .child(not_p)
                         .child(get_p(b, "enrolled"))
                         .build();
        b.add_root(any);
        full_def.invariants.emplace_back("active_requires_enrolled", b.finish());
    }

    // Transition guard: no_reopen_closed := (old_get("status") != "closed") || (new_get("status") == "closed")
    {
        AstBuilder b;
        NodeId old_s = b.node(op("lite3.active.old_get"), NodeCategory::Expr)
                           .attr("path", Value::from_string("status"))
                           .build();
        NodeId new_s = b.node(op("lite3.active.new_get"), NodeCategory::Expr)
                           .attr("path", Value::from_string("status"))
                           .build();
        NodeId not_closed = b.node(op("core.cmp.neq"), NodeCategory::Expr)
                                .child(old_s)
                                .child(lit_str(b, "closed"))
                                .build();
        NodeId stays_closed = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                                  .child(new_s)
                                  .child(lit_str(b, "closed"))
                                  .build();
        NodeId any = b.node(op("core.logic.any_of"), NodeCategory::Expr)
                         .child(not_closed)
                         .child(stays_closed)
                         .build();
        b.add_root(any);
        full_def.transition_guards.emplace_back("no_reopen_closed", b.finish());
    }

    // Constructor with precondition + body
    {
        ActiveMethodDef ctor;
        ctor.name = "init_study";
        ctor.description = "Initializes a new study";
        {
            AstBuilder b;
            NodeId gte = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                             .child(ctx_get_p(b, "score"))
                             .child(b.node(op("core.literal.f64"), NodeCategory::Expr)
                                        .attr("value", Value::from_f64(0.0))
                                        .build())
                             .build();
            b.add_root(gte);
            ctor.precondition = b.finish();
        }
        {
            AstBuilder b;
            NodeId seq = b.node(op("core.control.seq"), NodeCategory::Stmt)
                             .child(set_k(b, "status", lit_str(b, "draft")))
                             .child(set_k(b, "score", ctx_get_p(b, "score")))
                             .child(set_k(b, "enrolled", lit_bool(b, true)))
                             .child(set_k(b, "epoch", lit_i64(b, 1)))
                             .build();
            b.add_root(seq);
            ctor.body = b.finish();
        }
        full_def.constructor = std::move(ctor);
    }

    // Method 1: activate (with precondition + description)
    {
        ActiveMethodDef m;
        m.name = "activate";
        m.description = "Transition draft -> active";
        {
            AstBuilder b;
            NodeId eq = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                            .child(get_p(b, "status"))
                            .child(lit_str(b, "draft"))
                            .build();
            b.add_root(eq);
            m.precondition = b.finish();
        }
        {
            AstBuilder b;
            NodeId cp = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
            NodeId s_st = set_k(b, "status", lit_str(b, "active"));
            NodeId s_ep = set_k(b, "epoch",
                                b.node(op("core.arith.add"), NodeCategory::Expr)
                                    .child(get_p(b, "epoch"))
                                    .child(lit_i64(b, 1))
                                    .build());
            NodeId seq = b.node(op("core.control.seq"), NodeCategory::Stmt)
                             .child(cp)
                             .child(s_st)
                             .child(s_ep)
                             .build();
            b.add_root(seq);
            m.body = b.finish();
        }
        full_def.methods.push_back(std::move(m));
    }

    // Method 2: close (without precondition)
    {
        ActiveMethodDef m;
        m.name = "close";
        m.description = "Close the study";
        {
            AstBuilder b;
            NodeId cp = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
            NodeId s_st = set_k(b, "status", lit_str(b, "closed"));
            NodeId seq = b.node(op("core.control.seq"), NodeCategory::Stmt)
                             .child(cp)
                             .child(s_st)
                             .build();
            b.add_root(seq);
            m.body = b.finish();
        }
        full_def.methods.push_back(std::move(m));
    }

    // Migration from "1" -> "2"
    {
        AstBuilder b;
        NodeId cp = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId s_en = b.node(op("lite3.lens.set_if_missing"), NodeCategory::Stmt)
                          .attr("key", Value::from_string("enrolled"))
                          .child(lit_bool(b, true))
                          .build();
        NodeId seq = b.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(cp)
                         .child(s_en)
                         .build();
        b.add_root(seq);
        full_def.migrations.emplace_back("1", b.finish());
    }

    auto orig_res = ActiveType::compile(full_def, &mixin_reg, schema);
    ASSERT_TRUE(orig_res.ok());
    const auto orig = orig_res.value();

    // 3. JSON roundtrip (standalone, WITHOUT mixin_registry!)
    auto json_res = orig->encode_json();
    ASSERT_TRUE(json_res.ok());
    const std::string& encoded_json = json_res.value();
    ASSERT_FALSE(encoded_json.empty());

    auto from_json_res = ActiveType::compile_json(encoded_json, nullptr, schema);
    ASSERT_TRUE(from_json_res.ok());
    const auto from_json = from_json_res.value();
    ASSERT_EQ(from_json->type_fingerprint(), orig->type_fingerprint());
    ASSERT_EQ(from_json->qualified_name(), orig->qualified_name());
    ASSERT_EQ(from_json->description(), orig->description());

    // 4. Lite3 binary roundtrip (standalone, WITHOUT mixin_registry!)
    lite3cpp::Buffer encoded_lite3(4096);
    auto lite3_enc_res = orig->encode_lite3(encoded_lite3);
    ASSERT_TRUE(lite3_enc_res.ok());
    ASSERT_GT(encoded_lite3.size(), 0u);

    auto from_lite3_res = ActiveType::compile_lite3(encoded_lite3, nullptr, schema);
    ASSERT_TRUE(from_lite3_res.ok());
    const auto from_lite3 = from_lite3_res.value();
    ASSERT_EQ(from_lite3->type_fingerprint(), orig->type_fingerprint());
    ASSERT_EQ(from_lite3->qualified_name(), orig->qualified_name());
    ASSERT_EQ(from_lite3->description(), orig->description());

    // 5. Execute identically on live objects across orig, from_json, and from_lite3
    auto verify_live_execution = [&](const ActiveType& ty) {
        EvalFrame frame;
        lite3cpp::Buffer args(128);
        args.init_object();
        args.set_f64(0, hk("score"), 88.25);

        lite3cpp::Buffer obj1(512);
        auto cr = ty.create_object(obj1, frame, args.view(), true);
        ASSERT_TRUE(cr.ok);
        ASSERT_EQ(*obj1.try_get_str(0, hk("status")), "draft");
        ASSERT_EQ(*obj1.try_get_i64(0, hk("epoch")), 1);
        ASSERT_EQ(*obj1.try_get_i64(0, hk("__fp")), static_cast<int64_t>(orig->type_fingerprint()));

        auto p_draft = ty.eval_property(obj1.view(), "is_active", frame);
        ASSERT_TRUE(p_draft.ok());
        ASSERT_EQ(p_draft.value.as_bool(), false);

        lite3cpp::Buffer obj2(512);
        auto mr1 = ty.invoke_method(obj1.view(), "activate", obj2, frame);
        ASSERT_TRUE(mr1.ok);
        ASSERT_EQ(*obj2.try_get_str(0, hk("status")), "active");
        ASSERT_EQ(*obj2.try_get_i64(0, hk("epoch")), 2);

        auto p_act = ty.eval_property(obj2.view(), "is_active", frame);
        ASSERT_TRUE(p_act.ok());
        ASSERT_EQ(p_act.value.as_bool(), true);

        // Transition guard from mixin (epoch_monotonic) rejects epoch regression
        lite3cpp::Buffer regressed(obj2);
        regressed.set_i64(0, hk("epoch"), 1);
        auto tr_bad = ty.can_transition(obj2.view(), regressed.view(), frame);
        ASSERT_FALSE(tr_bad.ok);
        ASSERT_EQ(tr_bad.check_name, "epoch_monotonic");

        // Close study, then verify no_reopen_closed guard
        lite3cpp::Buffer obj3(512);
        auto mr2 = ty.invoke_method(obj2.view(), "close", obj3, frame);
        ASSERT_TRUE(mr2.ok);
        ASSERT_EQ(*obj3.try_get_str(0, hk("status")), "closed");
        auto tr_reopen = ty.can_transition(obj3.view(), obj2.view(), frame);
        ASSERT_FALSE(tr_reopen.ok);
        ASSERT_EQ(tr_reopen.check_name, "no_reopen_closed");

        // Migration from v1
        lite3cpp::Buffer v1_obj(256);
        v1_obj.init_object();
        v1_obj.set_str(0, hk("status"), "active");
        v1_obj.set_f64(0, hk("score"), 50.0);
        v1_obj.set_i64(0, hk("epoch"), 1);
        lite3cpp::Buffer migrated(512);
        auto mig = ty.migrate(v1_obj.view(), "1", migrated, frame);
        ASSERT_TRUE(mig.ok);
        ASSERT_EQ(*migrated.try_get_bool(0, hk("enrolled")), true);
    };

    verify_live_execution(*orig);
    verify_live_execution(*from_json);
    verify_live_execution(*from_lite3);

    // 6. Verify hand-authored JSON with "mixins" resolves against mixin_reg
    {
        const std::string hand_json = R"({
            "name": "clinical.LiteStudy",
            "version": "1",
            "description": "Uses Audited mixin",
            "mixins": ["common.Audited@1"],
            "fields": [
                {"name": "score", "type": "f64", "required": true, "min_f64": 0, "max_f64": 100}
            ]
        })";
        auto r_no_reg = ActiveType::compile_json(hand_json, nullptr, schema);
        ASSERT_FALSE(r_no_reg.ok());
        auto r_with_reg = ActiveType::compile_json(hand_json, &mixin_reg, schema);
        ASSERT_TRUE(r_with_reg.ok());
        ASSERT_EQ(r_with_reg.value()->fields().size(), 2u);
    }

    // 7. Verify export_schema_json() produces valid JSON with all expected metadata
    {
        const std::string schema_json = orig->export_schema_json();
        ASSERT_FALSE(schema_json.empty());

        lite3cpp::Buffer parsed = lite3cpp::lite3_json::from_json_string(schema_json);
        ASSERT_EQ(*parsed.try_get_str(0, hk("name")), "clinical.Study");
        ASSERT_EQ(*parsed.try_get_str(0, hk("version")), "2");
        ASSERT_EQ(*parsed.try_get_str(0, hk("qualified_name")), "clinical.Study@2");
        ASSERT_EQ(*parsed.try_get_str(0, hk("description")), full_def.description);
        ASSERT_TRUE(parsed.try_get_str(0, hk("type_fingerprint")).has_value());
        const std::string_view fp_hex = *parsed.try_get_str(0, hk("type_fingerprint"));
        char expected_fp[20];
        std::snprintf(expected_fp, sizeof(expected_fp), "0x%016llx",
                      static_cast<unsigned long long>(orig->type_fingerprint()));
        ASSERT_EQ(fp_hex, std::string_view(expected_fp));
        ASSERT_EQ(parsed.get_type_noexcept(0, hk("type_fingerprint_u64")), lite3cpp::Type::Invalid);
        ASSERT_EQ(*parsed.try_get_bool(0, hk("has_constructor")), true);

        const auto fields_arr = parsed.try_get_arr(0, hk("fields"));
        ASSERT_TRUE(fields_arr.has_value());
        ASSERT_EQ(parsed.view().arr_size(*fields_arr), orig->fields().size());

        const auto inv_arr = parsed.try_get_arr(0, hk("invariants"));
        ASSERT_TRUE(inv_arr.has_value());
        ASSERT_EQ(parsed.view().arr_size(*inv_arr), 1u);
        ASSERT_EQ(*parsed.arr_try_get_str(*inv_arr, 0), "active_requires_enrolled");

        const auto prop_arr = parsed.try_get_arr(0, hk("properties"));
        ASSERT_TRUE(prop_arr.has_value());
        ASSERT_EQ(parsed.view().arr_size(*prop_arr), 1u);
        ASSERT_EQ(*parsed.arr_try_get_str(*prop_arr, 0), "is_active");

        const auto guards_arr = parsed.try_get_arr(0, hk("transition_guards"));
        ASSERT_TRUE(guards_arr.has_value());
        ASSERT_EQ(parsed.view().arr_size(*guards_arr), 2u);

        const auto methods_arr = parsed.try_get_arr(0, hk("methods"));
        ASSERT_TRUE(methods_arr.has_value());
        ASSERT_EQ(parsed.view().arr_size(*methods_arr), 2u);
        const auto m0 = parsed.arr_try_get_obj(*methods_arr, 0);
        ASSERT_TRUE(m0.has_value());
        ASSERT_EQ(*parsed.try_get_str(*m0, hk("name")), "activate");
        ASSERT_EQ(*parsed.try_get_str(*m0, hk("description")), "Transition draft -> active");
        ASSERT_EQ(*parsed.try_get_bool(*m0, hk("has_precondition")), true);
        const auto m1 = parsed.arr_try_get_obj(*methods_arr, 1);
        ASSERT_TRUE(m1.has_value());
        ASSERT_EQ(*parsed.try_get_str(*m1, hk("name")), "close");
        ASSERT_EQ(*parsed.try_get_bool(*m1, hk("has_precondition")), false);

        const auto mig_arr = parsed.try_get_arr(0, hk("migrations"));
        ASSERT_TRUE(mig_arr.has_value());
        ASSERT_EQ(parsed.view().arr_size(*mig_arr), 1u);
        ASSERT_EQ(*parsed.arr_try_get_str(*mig_arr, 0), "1");
    }

    // 8. Malformed JSON and Lite3 fail-closed checks
    {
        ASSERT_FALSE(ActiveType::compile_json("", nullptr, schema).ok());
        ASSERT_FALSE(ActiveType::compile_json("{not valid json", nullptr, schema).ok());
        ASSERT_FALSE(ActiveType::compile_json("[1, 2, 3]", nullptr, schema).ok());
        ASSERT_FALSE(ActiveType::compile_json("42", nullptr, schema).ok());
        // Missing name
        ASSERT_FALSE(ActiveType::compile_json(R"({"version": "1"})", nullptr, schema).ok());
        // Empty name
        ASSERT_FALSE(ActiveType::compile_json(R"({"name": ""})", nullptr, schema).ok());
        // Wrong version type
        ASSERT_FALSE(ActiveType::compile_json(R"({"name": "a.B", "version": 1})", nullptr, schema).ok());
        // Unknown field type
        ASSERT_FALSE(ActiveType::compile_json(
            R"({"name": "a.B", "fields": [{"name": "x", "type": "bogus"}]})", nullptr, schema).ok());
        // Missing field type
        ASSERT_FALSE(ActiveType::compile_json(
            R"({"name": "a.B", "fields": [{"name": "x"}]})", nullptr, schema).ok());
        // Non-i64 min_i64
        ASSERT_FALSE(ActiveType::compile_json(
            R"({"name": "a.B", "fields": [{"name": "x", "type": "i64", "min_i64": 1.5}]})",
            nullptr, schema).ok());
        // Missing method body
        ASSERT_FALSE(ActiveType::compile_json(
            R"({"name": "a.B", "methods": [{"name": "do_thing"}]})", nullptr, schema).ok());
        // Missing constructor body
        ASSERT_FALSE(ActiveType::compile_json(
            R"({"name": "a.B", "constructor": {"name": "init"}})", nullptr, schema).ok());
        // Malformed embedded AST
        ASSERT_FALSE(ActiveType::compile_json(
            R"({"name": "a.B", "invariants": {"inv": {"version": 1, "roots": [{"op": "bad.unknown"}]}}})",
            nullptr, schema).ok());
        // Wrong invariants container type
        ASSERT_FALSE(ActiveType::compile_json(
            R"({"name": "a.B", "invariants": [1, 2]})", nullptr, schema).ok());

        // Truncated / non-object Lite3 buffer
        lite3cpp::Buffer empty_buf;
        ASSERT_FALSE(ActiveType::compile_lite3(empty_buf, nullptr, schema).ok());
        lite3cpp::Buffer arr_buf(128);
        arr_buf.init_array();
        ASSERT_FALSE(ActiveType::compile_lite3(arr_buf, nullptr, schema).ok());

        // Non-finite float bounds (+Inf, -Inf, NaN) rejected by both ActiveType::compile and compile_lite3
        const std::array<double, 3> bad_floats = {
            std::numeric_limits<double>::infinity(),
            -std::numeric_limits<double>::infinity(),
            std::numeric_limits<double>::quiet_NaN(),
        };
        for (double bad_v : bad_floats) {
            ActiveTypeDef bad_min_def;
            bad_min_def.name = "a.NonFiniteMin";
            bad_min_def.version = "1";
            FieldSpec fmin;
            fmin.name = "x";
            fmin.type = kTypeFloat64;
            fmin.min_f64 = bad_v;
            bad_min_def.fields.push_back(fmin);
            auto r_min = ActiveType::compile(bad_min_def, nullptr, schema);
            ASSERT_FALSE(r_min.ok());
            ASSERT_EQ(r_min.diagnostics()[0].code, ErrorCode::DomainValidationFailed);

            ActiveTypeDef bad_max_def;
            bad_max_def.name = "a.NonFiniteMax";
            bad_max_def.version = "1";
            FieldSpec fmax;
            fmax.name = "x";
            fmax.type = kTypeFloat64;
            fmax.max_f64 = bad_v;
            bad_max_def.fields.push_back(fmax);
            auto r_max = ActiveType::compile(bad_max_def, nullptr, schema);
            ASSERT_FALSE(r_max.ok());
            ASSERT_EQ(r_max.diagnostics()[0].code, ErrorCode::DomainValidationFailed);

            // Hand-crafted Lite3 buffers with non-finite min_f64 / max_f64 fail closed with WireDecodeError
            for (std::string_view bound_key : {std::string_view("min_f64"), std::string_view("max_f64")}) {
                lite3cpp::Buffer bad_l3(256);
                bad_l3.init_object();
                bad_l3.set_str(0, hk("name"), "a.NonFiniteL3");
                bad_l3.set_str(0, hk("version"), "1");
                const size_t f_arr = bad_l3.set_arr(0, hk("fields"));
                const size_t f_obj = bad_l3.arr_append_obj(f_arr);
                bad_l3.set_str(f_obj, hk("name"), "x");
                bad_l3.set_str(f_obj, hk("type"), "f64");
                bad_l3.set_f64(f_obj, hk(bound_key), bad_v);
                auto l3_res = ActiveType::compile_lite3(bad_l3, nullptr, schema);
                ASSERT_FALSE(l3_res.ok());
                ASSERT_EQ(l3_res.diagnostics()[0].code, ErrorCode::WireDecodeError);
            }
        }

        // Custom ExecLimits forwarded through compile_json and compile_lite3
        ExecLimits custom_limits;
        custom_limits.max_steps = 777;
        auto lim_json = ActiveType::compile_json(encoded_json, nullptr, schema, custom_limits);
        ASSERT_TRUE(lim_json.ok());
        ASSERT_EQ(lim_json.value()->limits().max_steps, 777u);
        auto lim_lite3 = ActiveType::compile_lite3(encoded_lite3, nullptr, schema, custom_limits);
        ASSERT_TRUE(lim_lite3.ok());
        ASSERT_EQ(lim_lite3.value()->limits().max_steps, 777u);
    }
}

TEST(active_envelope_single_batch_cache_hit_and_tamper_rejection) {
    auto schema = default_active_schema();
    ASSERT_TRUE(schema != nullptr);
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    // Build a mixin + derived ActiveType to also prove cross-peer envelope transport
    // works even when receiver's registry does NOT have mixins registered.
    ActiveTypeDef mixin_def;
    mixin_def.name = "env.Timestamped";
    mixin_def.version = "1";
    {
        FieldSpec f;
        f.name = "ts_us";
        f.type = kTypeInt64;
        f.required = true;
        f.min_i64 = 1;
        mixin_def.fields.push_back(std::move(f));
    }
    auto mixin_ty = ActiveType::compile(mixin_def, nullptr, schema).value();
    ActiveTypeRegistry sender_reg;
    ASSERT_TRUE(sender_reg.register_type(mixin_ty));

    ActiveTypeDef msg_def;
    msg_def.name = "env.Event";
    msg_def.version = "1";
    msg_def.mixins.push_back("env.Timestamped@1");
    {
        FieldSpec f;
        f.name = "kind";
        f.type = kTypeString;
        f.required = true;
        f.enum_values = {"open", "close"};
        msg_def.fields.push_back(std::move(f));
    }
    {
        AstBuilder b;
        NodeId gt = b.node(op("core.cmp.gt"), NodeCategory::Expr)
                        .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                   .attr("path", Value::from_string("ts_us"))
                                   .build())
                        .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                   .attr("value", Value::from_i64(0))
                                   .build())
                        .build();
        b.add_root(gt);
        msg_def.invariants.emplace_back("positive_ts", b.finish());
    }
    auto msg_ty = ActiveType::compile(msg_def, &sender_reg, schema).value();

    // Prepare 3 valid Lite3 objects
    auto make_event = [&](std::string_view kind, int64_t ts) {
        lite3cpp::Buffer b(128);
        b.init_object();
        b.set_str(0, hk("kind"), kind);
        b.set_i64(0, hk("ts_us"), ts);
        return b;
    };
    lite3cpp::Buffer ev0 = make_event("open", 100);
    lite3cpp::Buffer ev1 = make_event("close", 200);
    lite3cpp::Buffer ev2 = make_event("open", 300);

    // 1. pack_single -> unpack on fresh registry (cold path)
    lite3cpp::Buffer single_env(2048);
    {
        auto pr = ActiveEnvelope::pack_single(*msg_ty, ev0.view(), single_env);
        ASSERT_TRUE(pr.ok());
        ASSERT_GT(single_env.size(), 0u);
    }

    ActiveTypeRegistry receiver_reg;
    ASSERT_EQ(receiver_reg.size(), 0u);

    UnpackedEnvelope unpacked_single;
    {
        auto ur = ActiveEnvelope::unpack(single_env.view(), receiver_reg, unpacked_single);
        ASSERT_TRUE(ur.ok());
        ASSERT_TRUE(unpacked_single.type != nullptr);
        ASSERT_EQ(unpacked_single.type->type_fingerprint(), msg_ty->type_fingerprint());
        ASSERT_EQ(unpacked_single.type->qualified_name(), "env.Event@1");
        ASSERT_EQ(unpacked_single.items.size(), 1u);

        // Zero-copy check: item view points directly inside single_env
        const lite3cpp::BufferView item = unpacked_single.items[0];
        ASSERT_EQ(item.size(), ev0.size());
        ASSERT_EQ(std::memcmp(item.data(), ev0.data(), ev0.size()), 0);
        ASSERT_TRUE(item.data() >= single_env.data() &&
                    item.data() + item.size() <= single_env.data() + single_env.size());

        // Validate unpacked item with unpacked type
        EvalFrame frame;
        ASSERT_TRUE(unpacked_single.type->validate(item, frame).ok);

        // Cold path registered the type into receiver_reg
        ASSERT_EQ(receiver_reg.find_by_fingerprint(msg_ty->type_fingerprint()), unpacked_single.type);
    }

    // 2. Fast path (cache hit): second unpack reuses exact cached shared_ptr AND skips type_def!
    {
        UnpackedEnvelope fast_unpacked;
        auto ur = ActiveEnvelope::unpack(single_env.view(), receiver_reg, fast_unpacked);
        ASSERT_TRUE(ur.ok());
        ASSERT_EQ(fast_unpacked.type.get(), unpacked_single.type.get());
        ASSERT_EQ(fast_unpacked.items.size(), 1u);

        // Construct an envelope with NO type_def (or garbage type_def): fast path succeeds,
        // cold path on fresh registry fails closed!
        lite3cpp::Buffer stripped_env(512);
        stripped_env.init_object();
        stripped_env.set_i64(0, hk("__envelope"), 1);
        stripped_env.set_str(0, hk("type_name"), msg_ty->name());
        stripped_env.set_str(0, hk("type_version"), msg_ty->version());
        stripped_env.set_i64(0, hk("type_fp"), static_cast<int64_t>(msg_ty->type_fingerprint()));
        stripped_env.set_bytes(0, hk("data"),
                               std::span<const std::byte>(reinterpret_cast<const std::byte*>(ev1.data()),
                                                          ev1.size()));

        UnpackedEnvelope fast_stripped;
        ASSERT_TRUE(ActiveEnvelope::unpack(stripped_env.view(), receiver_reg, fast_stripped).ok());
        ASSERT_EQ(fast_stripped.type.get(), unpacked_single.type.get());
        ASSERT_EQ(fast_stripped.items.size(), 1u);
        ASSERT_EQ(*fast_stripped.items[0].try_get_i64(0, hk("ts_us")), 200);

        // Fresh registry cannot unpack stripped envelope without type_def
        ActiveTypeRegistry fresh_reg;
        UnpackedEnvelope cold_stripped;
        auto cold_r = ActiveEnvelope::unpack(stripped_env.view(), fresh_reg, cold_stripped);
        ASSERT_FALSE(cold_r.ok());
        ASSERT_EQ(cold_r.diagnostics()[0].code, ErrorCode::WireDecodeError);
        ASSERT_TRUE(cold_stripped.type == nullptr);
        ASSERT_TRUE(cold_stripped.items.empty());
    }

    // 3. pack_batch -> unpack on fresh registry (cold path) + zero-copy check
    {
        const std::array<lite3cpp::BufferView, 3> batch_in = {ev0.view(), ev1.view(), ev2.view()};
        lite3cpp::Buffer batch_env(4096);
        ASSERT_TRUE(ActiveEnvelope::pack_batch(*msg_ty, batch_in, batch_env).ok());

        ActiveTypeRegistry fresh_batch_reg;
        UnpackedEnvelope unpacked_batch;
        ASSERT_TRUE(ActiveEnvelope::unpack(batch_env.view(), fresh_batch_reg, unpacked_batch).ok());
        ASSERT_TRUE(unpacked_batch.type != nullptr);
        ASSERT_EQ(unpacked_batch.type->type_fingerprint(), msg_ty->type_fingerprint());
        ASSERT_EQ(unpacked_batch.items.size(), 3u);

        EvalFrame frame;
        for (size_t i = 0; i < 3; ++i) {
            const lite3cpp::BufferView got = unpacked_batch.items[i];
            const lite3cpp::BufferView exp = batch_in[i];
            ASSERT_EQ(got.size(), exp.size());
            ASSERT_EQ(std::memcmp(got.data(), exp.data(), exp.size()), 0);
            ASSERT_TRUE(got.data() >= batch_env.data() &&
                        got.data() + got.size() <= batch_env.data() + batch_env.size());
            ASSERT_TRUE(unpacked_batch.type->validate(got, frame).ok);
        }

        // Empty batch is valid
        lite3cpp::Buffer empty_batch_env(2048);
        ASSERT_TRUE(ActiveEnvelope::pack_batch(*msg_ty, {}, empty_batch_env).ok());
        UnpackedEnvelope unpacked_empty;
        ASSERT_TRUE(ActiveEnvelope::unpack(empty_batch_env.view(), fresh_batch_reg, unpacked_empty).ok());
        ASSERT_EQ(unpacked_empty.type.get(), unpacked_batch.type.get());
        ASSERT_TRUE(unpacked_empty.items.empty());
    }

    // 4. Tampered type_fp / type_name / type_version fail closed with SchemaFingerprintMismatch
    {
        lite3cpp::Buffer tampered_fp(single_env);
        tampered_fp.set_i64(0, hk("type_fp"), static_cast<int64_t>(msg_ty->type_fingerprint() ^ 0x1ULL));

        ActiveTypeRegistry fresh_reg;
        UnpackedEnvelope out;
        out.type = msg_ty;  // pre-populate to prove fail-closed reset
        out.items.push_back(ev0.view());

        auto tr = ActiveEnvelope::unpack(tampered_fp.view(), fresh_reg, out);
        ASSERT_FALSE(tr.ok());
        ASSERT_EQ(tr.diagnostics()[0].code, ErrorCode::SchemaFingerprintMismatch);
        ASSERT_TRUE(out.type == nullptr);
        ASSERT_TRUE(out.items.empty());
        ASSERT_EQ(fresh_reg.size(), 0u);

        // Tampered type_name on both cold path and warm path
        lite3cpp::Buffer tampered_name(single_env);
        tampered_name.set_str(0, hk("type_name"), "env.Evil");

        auto tr_cold_name = ActiveEnvelope::unpack(tampered_name.view(), fresh_reg, out);
        ASSERT_FALSE(tr_cold_name.ok());
        ASSERT_EQ(tr_cold_name.diagnostics()[0].code, ErrorCode::SchemaFingerprintMismatch);
        ASSERT_TRUE(out.type == nullptr);
        ASSERT_TRUE(out.items.empty());
        ASSERT_EQ(fresh_reg.size(), 0u);

        auto tr_warm_name = ActiveEnvelope::unpack(tampered_name.view(), receiver_reg, out);
        ASSERT_FALSE(tr_warm_name.ok());
        ASSERT_EQ(tr_warm_name.diagnostics()[0].code, ErrorCode::SchemaFingerprintMismatch);
        ASSERT_TRUE(out.type == nullptr);
        ASSERT_TRUE(out.items.empty());

        // Tampered type_version on both cold path and warm path
        lite3cpp::Buffer tampered_ver(single_env);
        tampered_ver.set_str(0, hk("type_version"), "999");

        auto tr_cold_ver = ActiveEnvelope::unpack(tampered_ver.view(), fresh_reg, out);
        ASSERT_FALSE(tr_cold_ver.ok());
        ASSERT_EQ(tr_cold_ver.diagnostics()[0].code, ErrorCode::SchemaFingerprintMismatch);
        ASSERT_TRUE(out.type == nullptr);
        ASSERT_TRUE(out.items.empty());
        ASSERT_EQ(fresh_reg.size(), 0u);

        auto tr_warm_ver = ActiveEnvelope::unpack(tampered_ver.view(), receiver_reg, out);
        ASSERT_FALSE(tr_warm_ver.ok());
        ASSERT_EQ(tr_warm_ver.diagnostics()[0].code, ErrorCode::SchemaFingerprintMismatch);
        ASSERT_TRUE(out.type == nullptr);
        ASSERT_TRUE(out.items.empty());
    }

    // 5. Invalid envelope magic, missing/duplicate payload, corrupted item, and aliasing
    {
        ActiveTypeRegistry fresh_reg;
        UnpackedEnvelope out;

        // Wrong magic (__envelope = 2)
        lite3cpp::Buffer bad_magic(single_env);
        bad_magic.set_i64(0, hk("__envelope"), 2);
        auto r_magic = ActiveEnvelope::unpack(bad_magic.view(), fresh_reg, out);
        ASSERT_FALSE(r_magic.ok());
        ASSERT_EQ(r_magic.diagnostics()[0].code, ErrorCode::WireDecodeError);
        ASSERT_TRUE(out.type == nullptr);
        ASSERT_TRUE(out.items.empty());

        // Missing payload (neither data nor batch)
        lite3cpp::Buffer no_payload(256);
        no_payload.init_object();
        no_payload.set_i64(0, hk("__envelope"), 1);
        no_payload.set_i64(0, hk("type_fp"), static_cast<int64_t>(msg_ty->type_fingerprint()));
        auto r_nopay = ActiveEnvelope::unpack(no_payload.view(), receiver_reg, out);
        ASSERT_FALSE(r_nopay.ok());
        ASSERT_EQ(r_nopay.diagnostics()[0].code, ErrorCode::WireDecodeError);

        // Both data and batch present
        lite3cpp::Buffer both_payload(single_env);
        both_payload.set_arr(0, hk("batch"));
        auto r_both = ActiveEnvelope::unpack(both_payload.view(), receiver_reg, out);
        ASSERT_FALSE(r_both.ok());
        ASSERT_EQ(r_both.diagnostics()[0].code, ErrorCode::WireDecodeError);

        // Truncated envelope
        const std::array<uint8_t, 4> tiny = {1, 2, 3, 4};
        auto r_tiny = ActiveEnvelope::unpack(lite3cpp::BufferView(tiny.data(), tiny.size()), receiver_reg, out);
        ASSERT_FALSE(r_tiny.ok());
        ASSERT_EQ(r_tiny.diagnostics()[0].code, ErrorCode::WireDecodeError);

        // Aliasing in pack_single: must fail closed without clobbering ev0
        auto r_alias_single = ActiveEnvelope::pack_single(*msg_ty, ev0.view(), ev0);
        ASSERT_FALSE(r_alias_single.ok());
        ASSERT_EQ(r_alias_single.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(*ev0.try_get_str(0, hk("kind")), "open");

        // Aliasing in pack_batch: must fail closed without clobbering ev1
        const std::array<lite3cpp::BufferView, 2> alias_items = {ev0.view(), ev1.view()};
        auto r_alias_batch = ActiveEnvelope::pack_batch(*msg_ty, alias_items, ev1);
        ASSERT_FALSE(r_alias_batch.ok());
        ASSERT_EQ(r_alias_batch.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(*ev1.try_get_str(0, hk("kind")), "close");

        // Invalid data passed to pack_single / pack_batch clears out
        lite3cpp::Buffer stale(128);
        stale.init_object();
        stale.set_i64(0, hk("stale"), 1);
        auto r_bad_data = ActiveEnvelope::pack_single(
            *msg_ty, lite3cpp::BufferView(tiny.data(), tiny.size()), stale);
        ASSERT_FALSE(r_bad_data.ok());
        ASSERT_EQ(r_bad_data.diagnostics()[0].code, ErrorCode::WireDecodeError);
        ASSERT_EQ(stale.size(), 0u);

        stale.init_object();
        stale.set_i64(0, hk("stale"), 1);
        const std::array<lite3cpp::BufferView, 2> bad_batch = {
            ev0.view(), lite3cpp::BufferView(tiny.data(), tiny.size())};
        auto r_bad_batch = ActiveEnvelope::pack_batch(*msg_ty, bad_batch, stale);
        ASSERT_FALSE(r_bad_batch.ok());
        ASSERT_EQ(r_bad_batch.diagnostics()[0].code, ErrorCode::WireDecodeError);
        ASSERT_EQ(stale.size(), 0u);

        // Non-bytes element inside batch array fails closed
        lite3cpp::Buffer bad_batch_env(256);
        bad_batch_env.init_object();
        bad_batch_env.set_i64(0, hk("__envelope"), 1);
        bad_batch_env.set_i64(0, hk("type_fp"), static_cast<int64_t>(msg_ty->type_fingerprint()));
        const size_t b_arr = bad_batch_env.set_arr(0, hk("batch"));
        bad_batch_env.arr_append_i64(b_arr, 12345);
        auto r_nonbytes = ActiveEnvelope::unpack(bad_batch_env.view(), receiver_reg, out);
        ASSERT_FALSE(r_nonbytes.ok());
        ASSERT_EQ(r_nonbytes.diagnostics()[0].code, ErrorCode::WireDecodeError);
        ASSERT_TRUE(out.type == nullptr);
        ASSERT_TRUE(out.items.empty());

        // Truncated/non-object bytes inside 'data' fails closed
        lite3cpp::Buffer bad_data_env(256);
        bad_data_env.init_object();
        bad_data_env.set_i64(0, hk("__envelope"), 1);
        bad_data_env.set_i64(0, hk("type_fp"), static_cast<int64_t>(msg_ty->type_fingerprint()));
        bad_data_env.set_bytes(
            0, hk("data"),
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(tiny.data()), tiny.size()));
        auto r_bad_data_payload = ActiveEnvelope::unpack(bad_data_env.view(), receiver_reg, out);
        ASSERT_FALSE(r_bad_data_payload.ok());
        ASSERT_EQ(r_bad_data_payload.diagnostics()[0].code, ErrorCode::WireDecodeError);
        ASSERT_TRUE(out.type == nullptr);
        ASSERT_TRUE(out.items.empty());

        // Corrupt cold-path 'type_def' bytes fail closed and do not pollute registry
        lite3cpp::Buffer bad_td_env(single_env);
        bad_td_env.set_bytes(
            0, hk("type_def"),
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(tiny.data()), tiny.size()));
        ActiveTypeRegistry cold_corrupt_reg;
        auto r_bad_td = ActiveEnvelope::unpack(bad_td_env.view(), cold_corrupt_reg, out);
        ASSERT_FALSE(r_bad_td.ok());
        ASSERT_EQ(r_bad_td.diagnostics()[0].code, ErrorCode::WireDecodeError);
        ASSERT_TRUE(out.type == nullptr);
        ASSERT_TRUE(out.items.empty());
        ASSERT_EQ(cold_corrupt_reg.size(), 0u);
    }
}
