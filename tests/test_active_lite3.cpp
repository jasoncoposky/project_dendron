#include "dendron/active_lite3.hpp"
#include "dendron/ast.hpp"
#include "dendron/bytecode.hpp"
#include "dendron/dialects.hpp"
#include "dendron/engine.hpp"
#include "dendron/pass.hpp"
#include "test_main.hpp"

#include "buffer.hpp"
#include "utils/hash.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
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

    EvalFrame frame;
    // Warmup
    ASSERT_TRUE(type.validate(view, frame).ok);
    auto warm_p = type.eval_property(view, "tier", frame);
    ASSERT_TRUE(warm_p.ok());
    ASSERT_EQ(warm_p.value.as_string_view(), "high");

    g_allocs.store(0, std::memory_order_relaxed);
    g_counting.store(true, std::memory_order_relaxed);
    for (int i = 0; i < 10000; ++i) {
        auto vr = type.validate(view, frame);
        if (!vr.ok) {
            g_counting.store(false, std::memory_order_relaxed);
            ASSERT_TRUE(false);
        }
        auto pr = type.eval_property(view, "tier", frame);
        if (!pr.ok() || pr.value.as_string_view() != "high") {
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
