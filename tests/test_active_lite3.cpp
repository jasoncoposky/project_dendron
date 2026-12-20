#include "dendron/active_lite3.hpp"
#include "dendron/ast.hpp"
#include "dendron/bytecode.hpp"
#include "dendron/dialects.hpp"
#include "dendron/engine.hpp"
#include "dendron/pass.hpp"
#include "test_main.hpp"

#include "buffer.hpp"
#include "utils/hash.hpp"

#include <string>
#include <string_view>
#include <unordered_map>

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

    // Missing property must return DomainValidationFailed
    auto missing_ref = make_prop_ref("nonexistent");
    auto res_missing = inline_active_properties(*missing_ref, *schema, props);
    ASSERT_FALSE(res_missing.ok());
    ASSERT_EQ(res_missing.diagnostics()[0].code, ErrorCode::DomainValidationFailed);

    // Excessive expansion depth (> 32) must return DepthLimitExceeded
    std::unordered_map<std::string, std::shared_ptr<const AstModule>> deep_props;
    for (int i = 0; i < 35; ++i) {
        deep_props["p" + std::to_string(i)] = make_prop_ref("p" + std::to_string(i + 1));
    }
    {
        AstBuilder b;
        NodeId r = b.node(op("core.literal.bool"), NodeCategory::Expr)
                       .attr("value", Value::from_bool(true))
                       .build();
        b.add_root(r);
        deep_props["p35"] = std::make_shared<AstModule>(b.build_mutable());
    }
    auto res_deep = inline_active_properties(*deep_props["p0"], *schema, deep_props);
    ASSERT_FALSE(res_deep.ok());
    ASSERT_EQ(res_deep.diagnostics()[0].code, ErrorCode::DepthLimitExceeded);
}
