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
#include <new>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>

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
