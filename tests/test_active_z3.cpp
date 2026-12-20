#include "dendron/active_z3.hpp"
#include "test_main.hpp"

#include <memory>
#include <string>
#include <string_view>

using namespace dendron;

TEST(active_z3_sat_and_unsat_type_detection) {
    auto schema = default_active_schema();
    ASSERT_TRUE(schema != nullptr);
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    // Valid satisfiable ActiveType
    ActiveTypeDef ok_def;
    ok_def.name = "z3.Counter";
    ok_def.version = "1";
    ok_def.fields.push_back(FieldSpec{"x", kTypeInt64, true, {}, int64_t{0}, int64_t{100}, {}, {}});
    {
        AstBuilder b;
        NodeId gte = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                         .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                    .attr("path", Value::from_string("x"))
                                    .build())
                         .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                    .attr("value", Value::from_i64(10))
                                    .build())
                         .build();
        b.add_root(gte);
        ok_def.invariants.emplace_back("x_ge_10", std::make_shared<AstModule>(b.build_mutable()));
    }
    auto ok_type = ActiveType::compile(ok_def);
    ASSERT_TRUE(ok_type.ok());

    ActiveTypeVerifier verifier;
    auto sat_res = verifier.check_satisfiable(*ok_type.value());
    ASSERT_EQ(sat_res.status, ActiveProofStatus::Proven);
    ASSERT_TRUE(sat_res.is_proven());
    ASSERT_TRUE(sat_res.exact);

    // Contradictory invariants: x > 10 && x < 5
    ActiveTypeDef bad_def;
    bad_def.name = "z3.Impossible";
    bad_def.version = "1";
    bad_def.fields.push_back(FieldSpec{"x", kTypeInt64, true, {}, {}, {}, {}, {}});
    {
        AstBuilder b;
        NodeId x1 = b.node(op("lite3.lens.get"), NodeCategory::Expr)
                        .attr("path", Value::from_string("x"))
                        .build();
        NodeId x2 = b.node(op("lite3.lens.get"), NodeCategory::Expr)
                        .attr("path", Value::from_string("x"))
                        .build();
        NodeId gt10 = b.node(op("core.cmp.gt"), NodeCategory::Expr)
                          .child(x1)
                          .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                     .attr("value", Value::from_i64(10))
                                     .build())
                          .build();
        NodeId lt5 = b.node(op("core.cmp.lt"), NodeCategory::Expr)
                         .child(x2)
                         .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                    .attr("value", Value::from_i64(5))
                                    .build())
                         .build();
        NodeId both = b.node(op("core.logic.all_of"), NodeCategory::Expr)
                          .child(gt10)
                          .child(lt5)
                          .build();
        b.add_root(both);
        bad_def.invariants.emplace_back("contradiction", std::make_shared<AstModule>(b.build_mutable()));
    }
    auto bad_type = ActiveType::compile(bad_def);
    ASSERT_TRUE(bad_type.ok());

    auto unsat_res = verifier.check_satisfiable(*bad_type.value());
    ASSERT_EQ(unsat_res.status, ActiveProofStatus::Counterexample);
    ASSERT_FALSE(unsat_res.is_proven());

    // Contradiction between float64 shape bounds [1.5, 10.0] and invariant score < 1.0
    ActiveTypeDef bad_f64_def;
    bad_f64_def.name = "z3.ImpossibleFloat";
    bad_f64_def.version = "1";
    bad_f64_def.fields.push_back(FieldSpec{"score", kTypeFloat64, true, {}, {}, {}, 1.5, 10.0});
    {
        AstBuilder b;
        NodeId lt1 = b.node(op("core.cmp.lt"), NodeCategory::Expr)
                         .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                    .attr("path", Value::from_string("score"))
                                    .build())
                         .child(b.node(op("core.literal.f64"), NodeCategory::Expr)
                                    .attr("value", Value::from_f64(1.0))
                                    .build())
                         .build();
        b.add_root(lt1);
        bad_f64_def.invariants.emplace_back("below_bound", std::make_shared<AstModule>(b.build_mutable()));
    }
    auto bad_f64_type = ActiveType::compile(bad_f64_def);
    ASSERT_TRUE(bad_f64_type.ok());
    ASSERT_EQ(verifier.check_satisfiable(*bad_f64_type.value()).status, ActiveProofStatus::Counterexample);
}

TEST(active_z3_inductive_preservation_and_buggy_method_counterexample) {
    auto schema = default_active_schema();
    ASSERT_TRUE(schema != nullptr);
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    ActiveTypeDef v1;
    v1.name = "z3.Vault";
    v1.version = "1";
    v1.fields.push_back(FieldSpec{"worm", kTypeInt64, true, {}, int64_t{0}, {}, {}, {}});
    v1.fields.push_back(FieldSpec{"imm", kTypeBool, true, {}, {}, {}, {}, {}});

    // Property: is_locked := get("worm") > ctx_get("now_us")
    {
        AstBuilder b;
        NodeId gt = b.node(op("core.cmp.gt"), NodeCategory::Expr)
                        .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                   .attr("path", Value::from_string("worm"))
                                   .build())
                        .child(b.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                                   .attr("path", Value::from_string("now_us"))
                                   .build())
                        .build();
        b.add_root(gt);
        v1.properties.emplace_back("is_locked", std::make_shared<AstModule>(b.build_mutable()));
    }

    // Guard: (!old_prop("is_locked")) || (new_get("worm") >= old_get("worm"))
    {
        AstBuilder b;
        NodeId not_locked =
            b.node(op("core.logic.not"), NodeCategory::Expr)
                .child(b.node(op("lite3.active.old_prop"), NodeCategory::Expr)
                           .attr("name", Value::from_string("is_locked"))
                           .build())
                .build();
        NodeId gte =
            b.node(op("core.cmp.gte"), NodeCategory::Expr)
                .child(b.node(op("lite3.active.new_get"), NodeCategory::Expr)
                           .attr("path", Value::from_string("worm"))
                           .build())
                .child(b.node(op("lite3.active.old_get"), NodeCategory::Expr)
                           .attr("path", Value::from_string("worm"))
                           .build())
                .build();
        NodeId g = b.node(op("core.logic.any_of"), NodeCategory::Expr)
                       .child(not_locked)
                       .child(gte)
                       .build();
        b.add_root(g);
        v1.transition_guards.emplace_back("worm_monotonic", std::make_shared<AstModule>(b.build_mutable()));
    }

    // Safe method `extend`: pre ctx.delta >= 0; body copy_all + set("worm", get("worm") + ctx_get("delta"))
    {
        AstBuilder pre;
        NodeId pr = pre.node(op("core.cmp.gte"), NodeCategory::Expr)
                        .child(pre.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                                   .attr("path", Value::from_string("delta"))
                                   .build())
                        .child(pre.node(op("core.literal.i64"), NodeCategory::Expr)
                                   .attr("value", Value::from_i64(0))
                                   .build())
                        .build();
        pre.add_root(pr);

        AstBuilder body;
        NodeId c_all = body.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId sum = body.node(op("core.arith.add"), NodeCategory::Expr)
                         .child(body.node(op("lite3.lens.get"), NodeCategory::Expr)
                                    .attr("path", Value::from_string("worm"))
                                    .build())
                         .child(body.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                                    .attr("path", Value::from_string("delta"))
                                    .build())
                         .build();
        NodeId set_w = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("worm"))
                           .child(sum)
                           .build();
        NodeId seq = body.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(c_all)
                         .child(set_w)
                         .build();
        body.add_root(seq);
        v1.methods.push_back(ActiveMethodDef{
            "extend",
            std::make_shared<AstModule>(pre.build_mutable()),
            std::make_shared<AstModule>(body.build_mutable()),
            "Safely extend WORM retention"});
    }

    // Buggy method `shrink_bug`: no precondition, sets worm = get("worm") - 1
    {
        AstBuilder body;
        NodeId c_all = body.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId sub = body.node(op("core.arith.sub"), NodeCategory::Expr)
                         .child(body.node(op("lite3.lens.get"), NodeCategory::Expr)
                                    .attr("path", Value::from_string("worm"))
                                    .build())
                         .child(body.node(op("core.literal.i64"), NodeCategory::Expr)
                                    .attr("value", Value::from_i64(1))
                                    .build())
                         .build();
        NodeId set_w = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("worm"))
                           .child(sub)
                           .build();
        NodeId seq = body.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(c_all)
                         .child(set_w)
                         .build();
        body.add_root(seq);
        v1.methods.push_back(ActiveMethodDef{
            "shrink_bug",
            nullptr,
            std::make_shared<AstModule>(body.build_mutable()),
            "Buggy shrink violating WORM lock and min_i64"});
    }

    auto compiled = ActiveType::compile(v1);
    ASSERT_TRUE(compiled.ok());

    ActiveTypeVerifier verifier;
    ASSERT_TRUE(verifier.check_satisfiable(*compiled.value()).is_proven());
    ASSERT_TRUE(verifier.prove_method_preserves_invariants(*compiled.value(), "extend").is_proven());

    auto bug_res = verifier.prove_method_preserves_invariants(*compiled.value(), "shrink_bug");
    ASSERT_EQ(bug_res.status, ActiveProofStatus::Counterexample);
    ASSERT_TRUE(bug_res.counterexample.has_value());
    ASSERT_EQ(bug_res.counterexample->assignments.count("old.worm"), 1u);
    ASSERT_EQ(bug_res.counterexample->assignments.count("new.worm"), 1u);

    // Unknown method must fail-closed with Error
    auto missing_res = verifier.prove_method_preserves_invariants(*compiled.value(), "nonexistent");
    ASSERT_EQ(missing_res.status, ActiveProofStatus::Error);

    // Transition property: active WORM lock implies new.worm >= old.worm
    auto tp_ok = verifier.prove_transition_property(*compiled.value(), [](SymbolicActiveEnv& env) {
        return z3::implies(env.eval_old_property("is_locked"),
                           env.new_field("worm") >= env.old_field("worm"));
    });
    ASSERT_TRUE(tp_ok.is_proven());

    // False transition property: active WORM lock does NOT imply strict increase (new.worm > old.worm)
    auto tp_false = verifier.prove_transition_property(*compiled.value(), [](SymbolicActiveEnv& env) {
        return z3::implies(env.eval_old_property("is_locked"),
                           env.new_field("worm") > env.old_field("worm"));
    });
    ASSERT_EQ(tp_false.status, ActiveProofStatus::Counterexample);
    ASSERT_TRUE(tp_false.counterexample.has_value());
    ASSERT_EQ(tp_false.counterexample->assignments.count("old.worm"), 1u);
    ASSERT_EQ(tp_false.counterexample->assignments.count("new.worm"), 1u);
}

TEST(active_z3_conditional_lens_and_string_fields) {
    auto schema = default_active_schema();
    ASSERT_TRUE(schema != nullptr);
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    ActiveTypeDef def;
    def.name = "z3.Replica";
    def.version = "1";
    // st: 0=Syncing, 1=Online, 2=Draining, 3=Offline
    def.fields.push_back(FieldSpec{"st", kTypeInt64, true, {}, int64_t{0}, int64_t{3}, {}, {}});
    def.fields.push_back(FieldSpec{"tier", kTypeString, true, {"hot", "warm", "cold"}, {}, {}, {}, {}});
    def.fields.push_back(FieldSpec{"rsn", kTypeString, false, {}, {}, {}, {}, {}});
    def.fields.push_back(FieldSpec{"note", kTypeString, false, {}, {}, {}, {}, {}});
    def.fields.push_back(FieldSpec{"legacy_tag", kTypeString, false, {}, {}, {}, {}, {}});
    def.fields.push_back(FieldSpec{"audit_tag", kTypeString, false, {}, {}, {}, {}, {}});

    // Property: is_readable := (st == 1) || (st == 2)
    {
        AstBuilder b;
        NodeId st1 = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                         .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                    .attr("path", Value::from_string("st"))
                                    .build())
                         .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                    .attr("value", Value::from_i64(1))
                                    .build())
                         .build();
        NodeId st2 = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                         .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                    .attr("path", Value::from_string("st"))
                                    .build())
                         .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                    .attr("value", Value::from_i64(2))
                                    .build())
                         .build();
        NodeId r = b.node(op("core.logic.any_of"), NodeCategory::Expr)
                       .child(st1)
                       .child(st2)
                       .build();
        b.add_root(r);
        def.properties.emplace_back("is_readable", std::make_shared<AstModule>(b.build_mutable()));
    }

    // Property: priority := ite(st == 1, 10, 0)
    {
        AstBuilder b;
        NodeId is_online = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                               .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                          .attr("path", Value::from_string("st"))
                                          .build())
                               .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                          .attr("value", Value::from_i64(1))
                                          .build())
                               .build();
        NodeId prio = b.node(op("core.logic.ite"), NodeCategory::Expr)
                          .child(is_online)
                          .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                     .attr("value", Value::from_i64(10))
                                     .build())
                          .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                     .attr("value", Value::from_i64(0))
                                     .build())
                          .build();
        b.add_root(prio);
        def.properties.emplace_back("priority", std::make_shared<AstModule>(b.build_mutable()));
    }

    // Invariant: (st != 3) || has("rsn")
    {
        AstBuilder b;
        NodeId not_off = b.node(op("core.cmp.neq"), NodeCategory::Expr)
                             .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                        .attr("path", Value::from_string("st"))
                                        .build())
                             .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                        .attr("value", Value::from_i64(3))
                                        .build())
                             .build();
        NodeId has_rsn = b.node(op("lite3.lens.has"), NodeCategory::Expr)
                             .attr("path", Value::from_string("rsn"))
                             .build();
        NodeId inv = b.node(op("core.logic.any_of"), NodeCategory::Expr)
                         .child(not_off)
                         .child(has_rsn)
                         .build();
        b.add_root(inv);
        def.invariants.emplace_back("offline_requires_reason", std::make_shared<AstModule>(b.build_mutable()));
    }

    // Guard: (old.st != 3) || (new.st == 3)
    {
        AstBuilder b;
        NodeId not_off = b.node(op("core.cmp.neq"), NodeCategory::Expr)
                             .child(b.node(op("lite3.active.old_get"), NodeCategory::Expr)
                                        .attr("path", Value::from_string("st"))
                                        .build())
                             .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                        .attr("value", Value::from_i64(3))
                                        .build())
                             .build();
        NodeId stays_off = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                               .child(b.node(op("lite3.active.new_get"), NodeCategory::Expr)
                                          .attr("path", Value::from_string("st"))
                                          .build())
                               .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                          .attr("value", Value::from_i64(3))
                                          .build())
                               .build();
        NodeId g = b.node(op("core.logic.any_of"), NodeCategory::Expr)
                       .child(not_off)
                       .child(stays_off)
                       .build();
        b.add_root(g);
        def.transition_guards.emplace_back("offline_terminal", std::make_shared<AstModule>(b.build_mutable()));
    }

    // Safe method `mark_offline`: exercises let/var, ctx_get string inference, core.control.if,
    // set_if_missing, mask, rename, drop.
    {
        AstBuilder pre;
        NodeId non_empty = pre.node(op("core.cmp.neq"), NodeCategory::Expr)
                               .child(pre.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                                          .attr("path", Value::from_string("reason"))
                                          .build())
                               .child(pre.node(op("core.literal.str"), NodeCategory::Expr)
                                          .attr("value", Value::from_string(""))
                                          .build())
                               .build();
        pre.add_root(non_empty);

        AstBuilder body;
        NodeId c_all = body.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId let_r = body.node(op("core.control.let"), NodeCategory::Stmt)
                           .attr("name", Value::from_string("r"))
                           .child(body.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                                      .attr("path", Value::from_string("reason"))
                                      .build())
                           .build();
        NodeId is_off = body.node(op("core.cmp.eq"), NodeCategory::Expr)
                            .child(body.node(op("lite3.lens.get"), NodeCategory::Expr)
                                       .attr("path", Value::from_string("st"))
                                       .build())
                            .child(body.node(op("core.literal.i64"), NodeCategory::Expr)
                                       .attr("value", Value::from_i64(3))
                                       .build())
                            .build();
        NodeId then_s = body.node(op("lite3.lens.set_if_missing"), NodeCategory::Stmt)
                            .attr("key", Value::from_string("rsn"))
                            .child(body.node(op("core.literal.str"), NodeCategory::Expr)
                                       .attr("value", Value::from_string("already_offline"))
                                       .build())
                            .build();
        NodeId set_st = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                            .attr("key", Value::from_string("st"))
                            .child(body.node(op("core.literal.i64"), NodeCategory::Expr)
                                       .attr("value", Value::from_i64(3))
                                       .build())
                            .build();
        NodeId set_rsn = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                             .attr("key", Value::from_string("rsn"))
                             .child(body.node(op("core.control.var"), NodeCategory::Expr)
                                        .attr("name", Value::from_string("r"))
                                        .build())
                             .build();
        NodeId else_s = body.node(op("core.control.seq"), NodeCategory::Stmt)
                            .child(set_st)
                            .child(set_rsn)
                            .build();
        NodeId if_s = body.node(op("core.control.if"), NodeCategory::Stmt)
                          .child(is_off)
                          .child(then_s)
                          .child(else_s)
                          .build();
        NodeId mask_note = body.node(op("lite3.lens.mask"), NodeCategory::Stmt)
                               .attr("key", Value::from_string("note"))
                               .child(body.node(op("core.literal.str"), NodeCategory::Expr)
                                          .attr("value", Value::from_string("redacted"))
                                          .build())
                               .build();
        NodeId ren = body.node(op("lite3.lens.rename"), NodeCategory::Stmt)
                         .attr("from", Value::from_string("legacy_tag"))
                         .attr("to", Value::from_string("audit_tag"))
                         .build();
        NodeId drp = body.node(op("lite3.lens.drop"), NodeCategory::Stmt)
                         .attr("key", Value::from_string("legacy_tag"))
                         .build();
        NodeId seq = body.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(c_all)
                         .child(let_r)
                         .child(if_s)
                         .child(mask_note)
                         .child(ren)
                         .child(drp)
                         .build();
        body.add_root(seq);
        def.methods.push_back(ActiveMethodDef{
            "mark_offline",
            std::make_shared<AstModule>(pre.build_mutable()),
            std::make_shared<AstModule>(body.build_mutable()),
            "Mark replica offline with reason"});
    }

    // Buggy method `offline_drop_reason`: sets st=3 and drops rsn -> violates invariant!
    {
        AstBuilder body;
        NodeId c_all = body.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId set_st = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                            .attr("key", Value::from_string("st"))
                            .child(body.node(op("core.literal.i64"), NodeCategory::Expr)
                                       .attr("value", Value::from_i64(3))
                                       .build())
                            .build();
        NodeId drp_rsn = body.node(op("lite3.lens.drop"), NodeCategory::Stmt)
                             .attr("key", Value::from_string("rsn"))
                             .build();
        NodeId seq = body.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(c_all)
                         .child(set_st)
                         .child(drp_rsn)
                         .build();
        body.add_root(seq);
        def.methods.push_back(ActiveMethodDef{
            "offline_drop_reason",
            nullptr,
            std::make_shared<AstModule>(body.build_mutable()),
            "Buggy method dropping required offline reason"});
    }

    auto compiled = ActiveType::compile(def);
    ASSERT_TRUE(compiled.ok());

    ActiveTypeVerifier verifier;
    ASSERT_TRUE(verifier.check_satisfiable(*compiled.value()).is_proven());

    // Prove: st == 3 => !is_readable
    auto p1 = verifier.prove_invariant_implies(*compiled.value(), [](SymbolicActiveEnv& env) {
        return z3::implies(env.field("st") == 3, !env.eval_property("is_readable"));
    });
    ASSERT_TRUE(p1.is_proven());

    // Prove: st == 3 => has("rsn")
    auto p2 = verifier.prove_invariant_implies(*compiled.value(), [](SymbolicActiveEnv& env) {
        return z3::implies(env.field("st") == 3, env.has_field("rsn"));
    });
    ASSERT_TRUE(p2.is_proven());

    // Prove: tier enum domain axiom
    auto p3 = verifier.prove_invariant_implies(*compiled.value(), [](SymbolicActiveEnv& env) {
        z3::context& c = env.z3_ctx();
        z3::expr t = env.field("tier");
        return (t == c.string_val("hot")) || (t == c.string_val("warm")) || (t == c.string_val("cold"));
    });
    ASSERT_TRUE(p3.is_proven());

    // Prove: st == 1 => priority == 10 (core.logic.ite)
    auto p4 = verifier.prove_invariant_implies(*compiled.value(), [](SymbolicActiveEnv& env) {
        return z3::implies(env.field("st") == 1, env.eval_property("priority") == 10);
    });
    ASSERT_TRUE(p4.is_proven());

    // Prove safe conditional method preserves invariants & guards
    auto m_ok = verifier.prove_method_preserves_invariants(*compiled.value(), "mark_offline");
    ASSERT_TRUE(m_ok.is_proven());

    // Buggy method dropping rsn produces Counterexample
    auto m_bug = verifier.prove_method_preserves_invariants(*compiled.value(), "offline_drop_reason");
    ASSERT_EQ(m_bug.status, ActiveProofStatus::Counterexample);
    ASSERT_TRUE(m_bug.counterexample.has_value());

    // Extra check: mask must never fabricate absent optional fields, copy_all_except + copy_field,
    // wrong-type writes fail cleanly as Counterexample, and for_each marks exact=false.
    ActiveTypeDef ops_def;
    ops_def.name = "z3.LensOps";
    ops_def.version = "1";
    ops_def.fields.push_back(FieldSpec{"tier", kTypeString, true, {"hot", "cold"}, {}, {}, {}, {}});
    ops_def.fields.push_back(FieldSpec{"note", kTypeString, false, {}, {}, {}, {}, {}});
    ops_def.fields.push_back(FieldSpec{"keep", kTypeInt64, true, {}, int64_t{0}, {}, {}, {}});
    // Guard: if note was absent, it stays absent (verifies mask never fabricates)
    {
        AstBuilder b;
        NodeId g = b.node(op("core.logic.any_of"), NodeCategory::Expr)
                       .child(b.node(op("lite3.active.old_has"), NodeCategory::Expr)
                                  .attr("path", Value::from_string("note"))
                                  .build())
                       .child(b.node(op("core.logic.not"), NodeCategory::Expr)
                                  .child(b.node(op("lite3.active.new_has"), NodeCategory::Expr)
                                             .attr("path", Value::from_string("note"))
                                             .build())
                                  .build())
                       .build();
        b.add_root(g);
        ops_def.transition_guards.emplace_back("no_fabricate_note", std::make_shared<AstModule>(b.build_mutable()));
    }
    // Method `redact`: copy_all_except(["keep"]) + copy_field("keep") + mask("note", "xxx")
    {
        AstBuilder body;
        ValueListEntries ex;
        ex.push_back(Value::from_string("keep"));
        NodeId cae = body.node(op("lite3.lens.copy_all_except"), NodeCategory::Stmt)
                         .attr("keys", Value::from_list(std::move(ex)))
                         .build();
        NodeId cf = body.node(op("lite3.lens.copy_field"), NodeCategory::Stmt)
                        .attr("src", Value::from_string("keep"))
                        .build();
        NodeId msk = body.node(op("lite3.lens.mask"), NodeCategory::Stmt)
                         .attr("key", Value::from_string("note"))
                         .child(body.node(op("core.literal.str"), NodeCategory::Expr)
                                    .attr("value", Value::from_string("xxx"))
                                    .build())
                         .build();
        NodeId seq = body.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(cae)
                         .child(cf)
                         .child(msk)
                         .build();
        body.add_root(seq);
        ops_def.methods.push_back(ActiveMethodDef{"redact", nullptr, std::make_shared<AstModule>(body.build_mutable()), ""});
    }
    // Method `wrong_type`: sets string field "tier" to int64 42 -> Counterexample!
    {
        AstBuilder body;
        NodeId c_all = body.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId bad_set = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                             .attr("key", Value::from_string("tier"))
                             .child(body.node(op("core.literal.i64"), NodeCategory::Expr)
                                        .attr("value", Value::from_i64(42))
                                        .build())
                             .build();
        NodeId seq = body.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(c_all)
                         .child(bad_set)
                         .build();
        body.add_root(seq);
        ops_def.methods.push_back(ActiveMethodDef{"wrong_type", nullptr, std::make_shared<AstModule>(body.build_mutable()), ""});
    }
    // Method `with_loop`: includes core.control.for_each dropping required field -> must NOT fail-open!
    {
        AstBuilder body;
        NodeId c_all = body.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        ValueListEntries items;
        items.push_back(Value::from_i64(1));
        NodeId lst = body.node(op("core.literal.list"), NodeCategory::Expr)
                         .attr("value", Value::from_list(std::move(items)))
                         .build();
        NodeId drp = body.node(op("lite3.lens.drop"), NodeCategory::Stmt)
                         .attr("key", Value::from_string("tier"))
                         .build();
        NodeId loop = body.node(op("core.control.for_each"), NodeCategory::Stmt)
                          .attr("var", Value::from_string("i"))
                          .child(lst)
                          .child(drp)
                          .build();
        NodeId seq = body.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(c_all)
                         .child(loop)
                         .build();
        body.add_root(seq);
        ops_def.methods.push_back(ActiveMethodDef{"with_loop", nullptr, std::make_shared<AstModule>(body.build_mutable()), ""});
    }
    // Method `with_early_return`: returns early before setting required field -> must NOT fail-open!
    {
        AstBuilder body;
        NodeId ret = body.node(op("core.control.return"), NodeCategory::Stmt).build();
        NodeId set_t = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("tier"))
                           .child(body.node(op("core.literal.str"), NodeCategory::Expr)
                                      .attr("value", Value::from_string("hot"))
                                      .build())
                           .build();
        NodeId set_k = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("keep"))
                           .child(body.node(op("core.literal.i64"), NodeCategory::Expr)
                                      .attr("value", Value::from_i64(1))
                                      .build())
                           .build();
        NodeId seq = body.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(ret)
                         .child(set_t)
                         .child(set_k)
                         .build();
        body.add_root(seq);
        ops_def.methods.push_back(ActiveMethodDef{"with_early_return", nullptr, std::make_shared<AstModule>(body.build_mutable()), ""});
    }
    auto ops_type = ActiveType::compile(ops_def);
    ASSERT_TRUE(ops_type.ok());
    ASSERT_TRUE(verifier.prove_method_preserves_invariants(*ops_type.value(), "redact").is_proven());
    auto wt_res = verifier.prove_method_preserves_invariants(*ops_type.value(), "wrong_type");
    ASSERT_EQ(wt_res.status, ActiveProofStatus::Counterexample);
    auto loop_res = verifier.prove_method_preserves_invariants(*ops_type.value(), "with_loop");
    ASSERT_EQ(loop_res.status, ActiveProofStatus::Unknown);
    ASSERT_FALSE(loop_res.is_proven());
    ASSERT_FALSE(loop_res.exact);
    auto ret_res = verifier.prove_method_preserves_invariants(*ops_type.value(), "with_early_return");
    ASSERT_EQ(ret_res.status, ActiveProofStatus::Unknown);
    ASSERT_FALSE(ret_res.is_proven());
    ASSERT_FALSE(ret_res.exact);
}

TEST(active_z3_migration_soundness_and_unsound_counterexample) {
    auto schema = default_active_schema();
    ASSERT_TRUE(schema != nullptr);
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    ActiveTypeDef v1_def;
    v1_def.name = "z3.Doc";
    v1_def.version = "1";
    v1_def.fields.push_back(FieldSpec{"count", kTypeInt64, true, {}, int64_t{0}, {}, {}, {}});
    v1_def.fields.push_back(FieldSpec{"score", kTypeFloat64, true, {}, {}, {}, 0.0, 100.0});
    auto v1 = ActiveType::compile(v1_def);
    ASSERT_TRUE(v1.ok());

    ActiveTypeVerifier verifier;

    // 1. Sound v1 -> v2 migration adding required enum field "tier"
    ActiveTypeDef v2_sound_def = v1_def;
    v2_sound_def.version = "2";
    v2_sound_def.fields.push_back(FieldSpec{"tier", kTypeString, true, {"hot", "cold"}, {}, {}, {}, {}});
    {
        AstBuilder mig;
        NodeId c_all = mig.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId set_t = mig.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("tier"))
                           .child(mig.node(op("core.literal.str"), NodeCategory::Expr)
                                      .attr("value", Value::from_string("hot"))
                                      .build())
                           .build();
        NodeId seq = mig.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(c_all)
                         .child(set_t)
                         .build();
        mig.add_root(seq);
        v2_sound_def.migrations.emplace_back("1", std::make_shared<AstModule>(mig.build_mutable()));
    }
    auto v2_sound = ActiveType::compile(v2_sound_def);
    ASSERT_TRUE(v2_sound.ok());
    ASSERT_TRUE(verifier.prove_migration_soundness(*v1.value(), *v2_sound.value()).is_proven());

    // 2. Unsound migration forgetting required v2 field "tier"
    ActiveTypeDef v2_missing_def = v1_def;
    v2_missing_def.version = "2";
    v2_missing_def.fields.push_back(FieldSpec{"tier", kTypeString, true, {"hot", "cold"}, {}, {}, {}, {}});
    {
        AstBuilder mig;
        NodeId c_all = mig.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        mig.add_root(c_all);
        v2_missing_def.migrations.emplace_back("1", std::make_shared<AstModule>(mig.build_mutable()));
    }
    auto v2_missing = ActiveType::compile(v2_missing_def);
    ASSERT_TRUE(v2_missing.ok());
    auto res_missing = verifier.prove_migration_soundness(*v1.value(), *v2_missing.value());
    ASSERT_EQ(res_missing.status, ActiveProofStatus::Counterexample);
    ASSERT_TRUE(res_missing.counterexample.has_value());

    // 3. Unsound migration violating a stronger v2 invariant (count >= 10 when v1 only guarantees count >= 0)
    ActiveTypeDef v2_bad_inv_def = v2_sound_def;
    {
        AstBuilder inv;
        NodeId gte = inv.node(op("core.cmp.gte"), NodeCategory::Expr)
                         .child(inv.node(op("lite3.lens.get"), NodeCategory::Expr)
                                    .attr("path", Value::from_string("count"))
                                    .build())
                         .child(inv.node(op("core.literal.i64"), NodeCategory::Expr)
                                    .attr("value", Value::from_i64(10))
                                    .build())
                         .build();
        inv.add_root(gte);
        v2_bad_inv_def.invariants.emplace_back("count_ge_10", std::make_shared<AstModule>(inv.build_mutable()));
    }
    auto v2_bad_inv = ActiveType::compile(v2_bad_inv_def);
    ASSERT_TRUE(v2_bad_inv.ok());
    auto res_bad_inv = verifier.prove_migration_soundness(*v1.value(), *v2_bad_inv.value());
    ASSERT_EQ(res_bad_inv.status, ActiveProofStatus::Counterexample);
    ASSERT_TRUE(res_bad_inv.counterexample.has_value());
    ASSERT_EQ(res_bad_inv.counterexample->assignments.count("old.count"), 1u);

    // 4. Missing migration entry fails closed with Error
    ActiveTypeDef v2_no_mig_def = v1_def;
    v2_no_mig_def.version = "2";
    auto v2_no_mig = ActiveType::compile(v2_no_mig_def);
    ASSERT_TRUE(v2_no_mig.ok());
    ASSERT_EQ(verifier.prove_migration_soundness(*v1.value(), *v2_no_mig.value()).status,
              ActiveProofStatus::Error);

    // 5. Migration with early return before setting required field must return Unknown (fail-closed)
    ActiveTypeDef v2_ret_mig_def = v1_def;
    v2_ret_mig_def.version = "2";
    v2_ret_mig_def.fields.push_back(FieldSpec{"tier", kTypeString, true, {"hot", "cold"}, {}, {}, {}, {}});
    {
        AstBuilder mig;
        NodeId c_all = mig.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId ret = mig.node(op("core.control.return"), NodeCategory::Stmt).build();
        NodeId set_t = mig.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("tier"))
                           .child(mig.node(op("core.literal.str"), NodeCategory::Expr)
                                      .attr("value", Value::from_string("hot"))
                                      .build())
                           .build();
        NodeId seq = mig.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(c_all)
                         .child(ret)
                         .child(set_t)
                         .build();
        mig.add_root(seq);
        v2_ret_mig_def.migrations.emplace_back("1", std::make_shared<AstModule>(mig.build_mutable()));
    }
    auto v2_ret_mig = ActiveType::compile(v2_ret_mig_def);
    ASSERT_TRUE(v2_ret_mig.ok());
    auto ret_mig_res = verifier.prove_migration_soundness(*v1.value(), *v2_ret_mig.value());
    ASSERT_EQ(ret_mig_res.status, ActiveProofStatus::Unknown);
    ASSERT_FALSE(ret_mig_res.is_proven());
    ASSERT_FALSE(ret_mig_res.exact);
}

TEST(active_z3_guard_unqualified_reads_new_and_ktype_any_post_state) {
    auto schema = default_active_schema();
    ASSERT_TRUE(schema != nullptr);
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    // 1. Transition guard with unqualified lite3.lens.get and lite3.active.prop MUST read new_view
    //    (matching runtime ActiveType::can_transition semantics!).
    ActiveTypeDef guard_def;
    guard_def.name = "z3.GuardNewView";
    guard_def.version = "1";
    guard_def.fields.push_back(FieldSpec{"ver", kTypeInt64, true, {}, int64_t{0}, {}, {}, {}});
    // Property: is_positive := get("ver") > 0
    {
        AstBuilder b;
        NodeId p = b.node(op("core.cmp.gt"), NodeCategory::Expr)
                       .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                  .attr("path", Value::from_string("ver"))
                                  .build())
                       .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                  .attr("value", Value::from_i64(0))
                                  .build())
                       .build();
        b.add_root(p);
        guard_def.properties.emplace_back("is_positive", std::make_shared<AstModule>(b.build_mutable()));
    }
    // Guard: get("ver") >= old_get("ver") && prop("is_positive")
    // (unqualified get("ver") and prop("is_positive") read new_view at runtime!)
    {
        AstBuilder b;
        NodeId mono = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                          .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                     .attr("path", Value::from_string("ver"))
                                     .build())
                          .child(b.node(op("lite3.active.old_get"), NodeCategory::Expr)
                                     .attr("path", Value::from_string("ver"))
                                     .build())
                          .build();
        NodeId pos = b.node(op("lite3.active.prop"), NodeCategory::Expr)
                         .attr("name", Value::from_string("is_positive"))
                         .build();
        NodeId both = b.node(op("core.logic.all_of"), NodeCategory::Expr)
                          .child(mono)
                          .child(pos)
                          .build();
        b.add_root(both);
        guard_def.transition_guards.emplace_back("monotonic_and_pos", std::make_shared<AstModule>(b.build_mutable()));
    }
    // Safe method `bump`: sets ver = old.ver + 1 (always >= 1 > 0 and >= old.ver)
    {
        AstBuilder body;
        NodeId sum = body.node(op("core.arith.add"), NodeCategory::Expr)
                         .child(body.node(op("lite3.lens.get"), NodeCategory::Expr)
                                    .attr("path", Value::from_string("ver"))
                                    .build())
                         .child(body.node(op("core.literal.i64"), NodeCategory::Expr)
                                    .attr("value", Value::from_i64(1))
                                    .build())
                         .build();
        NodeId set_v = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("ver"))
                           .child(sum)
                           .build();
        body.add_root(set_v);
        guard_def.methods.push_back(ActiveMethodDef{"bump", nullptr, std::make_shared<AstModule>(body.build_mutable()), ""});
    }
    // Buggy method `zero_out`: sets ver = 0 (violates unqualified prop("is_positive") on new_view!)
    {
        AstBuilder body;
        NodeId set_v = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("ver"))
                           .child(body.node(op("core.literal.i64"), NodeCategory::Expr)
                                      .attr("value", Value::from_i64(0))
                                      .build())
                           .build();
        body.add_root(set_v);
        guard_def.methods.push_back(ActiveMethodDef{"zero_out", nullptr, std::make_shared<AstModule>(body.build_mutable()), ""});
    }

    auto guard_type = ActiveType::compile(guard_def);
    ASSERT_TRUE(guard_type.ok());

    // Confirm runtime can_transition rejects old.ver=5 -> new.ver=0 and accepts old.ver=0 -> new.ver=1
    {
        lite3cpp::Buffer b_old(128), b_new(128);
        b_old.init_object();
        b_old.set_i64(0, lite3cpp::HashedKey("ver"), 5);
        b_new.init_object();
        b_new.set_i64(0, lite3cpp::HashedKey("ver"), 0);
        EvalFrame frame;
        ASSERT_FALSE(guard_type.value()->can_transition(b_old.view(), b_new.view(), frame).ok);

        b_old.set_i64(0, lite3cpp::HashedKey("ver"), 0);
        b_new.set_i64(0, lite3cpp::HashedKey("ver"), 1);
        ASSERT_TRUE(guard_type.value()->can_transition(b_old.view(), b_new.view(), frame).ok);
    }

    ActiveTypeVerifier verifier;
    // Transition property: guard implies new.ver > 0 (would FAIL if guard mistakenly read old.ver!)
    auto tp = verifier.prove_transition_property(*guard_type.value(), [](SymbolicActiveEnv& env) {
        return (env.new_field("ver") > 0) && (env.new_field("ver") >= env.old_field("ver"));
    });
    ASSERT_TRUE(tp.is_proven());
    // Must NOT falsely prove old.ver > 0 (since old.ver == 0 is valid!)
    auto tp_old = verifier.prove_transition_property(*guard_type.value(), [](SymbolicActiveEnv& env) {
        return env.old_field("ver") > 0;
    });
    ASSERT_EQ(tp_old.status, ActiveProofStatus::Counterexample);

    ASSERT_TRUE(verifier.prove_method_preserves_invariants(*guard_type.value(), "bump").is_proven());
    ASSERT_EQ(verifier.prove_method_preserves_invariants(*guard_type.value(), "zero_out").status,
              ActiveProofStatus::Counterexample);

    // 2. kTypeAny field written to a string or bool in a method and checked by a post-state invariant
    //    (verifies collect_shape_axioms does NOT clobber all_vars["new.<k>"] with int_const!).
    ActiveTypeDef any_def;
    any_def.name = "z3.AnyPayload";
    any_def.version = "1";
    any_def.fields.push_back(FieldSpec{"tag", kTypeAny, true, {}, {}, {}, {}, {}});
    any_def.fields.push_back(FieldSpec{"ok", kTypeAny, true, {}, {}, {}, {}, {}});
    // Invariant: get("tag") == "sealed" && get("ok") == true
    {
        AstBuilder b;
        NodeId eq_tag = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                            .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                       .attr("path", Value::from_string("tag"))
                                       .build())
                            .child(b.node(op("core.literal.str"), NodeCategory::Expr)
                                       .attr("value", Value::from_string("sealed"))
                                       .build())
                            .build();
        NodeId eq_ok = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                           .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                      .attr("path", Value::from_string("ok"))
                                      .build())
                           .child(b.node(op("core.literal.bool"), NodeCategory::Expr)
                                      .attr("value", Value::from_bool(true))
                                      .build())
                           .build();
        NodeId both = b.node(op("core.logic.all_of"), NodeCategory::Expr)
                          .child(eq_tag)
                          .child(eq_ok)
                          .build();
        b.add_root(both);
        any_def.invariants.emplace_back("sealed_and_ok", std::make_shared<AstModule>(b.build_mutable()));
    }
    // Safe method `seal`: uses core.control.let + sets tag="sealed", ok=true
    {
        AstBuilder body;
        NodeId let_s = body.node(op("core.control.let"), NodeCategory::Stmt)
                           .attr("name", Value::from_string("lbl"))
                           .child(body.node(op("core.literal.str"), NodeCategory::Expr)
                                      .attr("value", Value::from_string("sealed"))
                                      .build())
                           .build();
        NodeId set_tag = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                             .attr("key", Value::from_string("tag"))
                             .child(body.node(op("core.control.var"), NodeCategory::Expr)
                                        .attr("name", Value::from_string("lbl"))
                                        .build())
                             .build();
        NodeId set_ok = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                            .attr("key", Value::from_string("ok"))
                            .child(body.node(op("core.literal.bool"), NodeCategory::Expr)
                                       .attr("value", Value::from_bool(true))
                                       .build())
                            .build();
        NodeId seq = body.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(let_s)
                         .child(set_tag)
                         .child(set_ok)
                         .build();
        body.add_root(seq);
        any_def.methods.push_back(ActiveMethodDef{"seal", nullptr, std::make_shared<AstModule>(body.build_mutable()), ""});
    }
    // Buggy method `corrupt`: sets tag="broken", ok=false -> Counterexample!
    {
        AstBuilder body;
        NodeId set_tag = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                             .attr("key", Value::from_string("tag"))
                             .child(body.node(op("core.literal.str"), NodeCategory::Expr)
                                        .attr("value", Value::from_string("broken"))
                                        .build())
                             .build();
        NodeId set_ok = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                            .attr("key", Value::from_string("ok"))
                            .child(body.node(op("core.literal.bool"), NodeCategory::Expr)
                                       .attr("value", Value::from_bool(false))
                                       .build())
                            .build();
        NodeId seq = body.node(op("core.control.seq"), NodeCategory::Stmt)
                         .child(set_tag)
                         .child(set_ok)
                         .build();
        body.add_root(seq);
        any_def.methods.push_back(ActiveMethodDef{"corrupt", nullptr, std::make_shared<AstModule>(body.build_mutable()), ""});
    }

    auto any_type = ActiveType::compile(any_def);
    ASSERT_TRUE(any_type.ok());
    ASSERT_TRUE(verifier.prove_method_preserves_invariants(*any_type.value(), "seal").is_proven());
    auto corrupt_res = verifier.prove_method_preserves_invariants(*any_type.value(), "corrupt");
    ASSERT_EQ(corrupt_res.status, ActiveProofStatus::Counterexample);
    ASSERT_TRUE(corrupt_res.counterexample.has_value());
    ASSERT_EQ(corrupt_res.counterexample->assignments.at("new.tag"), "broken");
    ASSERT_EQ(corrupt_res.counterexample->assignments.at("new.ok"), "false");
}

TEST(active_z3_scoping_non_scalar_null_optional_dotted_and_ctx_default) {
    auto schema = default_active_schema();
    ASSERT_TRUE(schema != nullptr);
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    ActiveTypeVerifier verifier;

    // 1. Lexical scoping of `core.control.let` inside nested `seq` and `if` branches:
    //    outer `let x = -1`, inner `seq { let x = 10 }` or `if (cond) { let x = 10 } else { let x = 20 }`,
    //    then `set("count", var("x"))` MUST read outer x == -1 and catch violation as Counterexample!
    {
        ActiveTypeDef scope_def;
        scope_def.name = "z3.LexScope";
        scope_def.version = "1";
        scope_def.fields.push_back(FieldSpec{"count", kTypeInt64, true, {}, int64_t{0}, {}, {}, {}});
        // Nested seq shadowing
        {
            AstBuilder b;
            NodeId outer_let = b.node(op("core.control.let"), NodeCategory::Stmt)
                                   .attr("name", Value::from_string("x"))
                                   .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                              .attr("value", Value::from_i64(-1))
                                              .build())
                                   .build();
            NodeId inner_let = b.node(op("core.control.let"), NodeCategory::Stmt)
                                   .attr("name", Value::from_string("x"))
                                   .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                              .attr("value", Value::from_i64(10))
                                              .build())
                                   .build();
            NodeId inner_seq = b.node(op("core.control.seq"), NodeCategory::Stmt)
                                   .child(inner_let)
                                   .build();
            NodeId set_c = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                               .attr("key", Value::from_string("count"))
                               .child(b.node(op("core.control.var"), NodeCategory::Expr)
                                          .attr("name", Value::from_string("x"))
                                          .build())
                               .build();
            NodeId root = b.node(op("core.control.seq"), NodeCategory::Stmt)
                              .child(outer_let)
                              .child(inner_seq)
                              .child(set_c)
                              .build();
            b.add_root(root);
            scope_def.methods.push_back(ActiveMethodDef{"seq_shadow", nullptr, std::make_shared<AstModule>(b.build_mutable()), ""});
        }
        // If-branch shadowing
        {
            AstBuilder b;
            NodeId outer_let = b.node(op("core.control.let"), NodeCategory::Stmt)
                                   .attr("name", Value::from_string("x"))
                                   .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                              .attr("value", Value::from_i64(-1))
                                              .build())
                                   .build();
            NodeId cond = b.node(op("core.cmp.gt"), NodeCategory::Expr)
                              .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                         .attr("path", Value::from_string("count"))
                                         .build())
                              .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                         .attr("value", Value::from_i64(0))
                                         .build())
                              .build();
            NodeId then_let = b.node(op("core.control.let"), NodeCategory::Stmt)
                                  .attr("name", Value::from_string("x"))
                                  .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                             .attr("value", Value::from_i64(10))
                                             .build())
                                  .build();
            NodeId else_let = b.node(op("core.control.let"), NodeCategory::Stmt)
                                  .attr("name", Value::from_string("x"))
                                  .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                             .attr("value", Value::from_i64(20))
                                             .build())
                                  .build();
            NodeId if_s = b.node(op("core.control.if"), NodeCategory::Stmt)
                              .child(cond)
                              .child(then_let)
                              .child(else_let)
                              .build();
            NodeId set_c = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                               .attr("key", Value::from_string("count"))
                               .child(b.node(op("core.control.var"), NodeCategory::Expr)
                                          .attr("name", Value::from_string("x"))
                                          .build())
                               .build();
            NodeId root = b.node(op("core.control.seq"), NodeCategory::Stmt)
                              .child(outer_let)
                              .child(if_s)
                              .child(set_c)
                              .build();
            b.add_root(root);
            scope_def.methods.push_back(ActiveMethodDef{"if_shadow", nullptr, std::make_shared<AstModule>(b.build_mutable()), ""});
        }
        auto scope_type = ActiveType::compile(scope_def);
        ASSERT_TRUE(scope_type.ok());
        ASSERT_EQ(verifier.prove_method_preserves_invariants(*scope_type.value(), "seq_shadow").status,
                  ActiveProofStatus::Counterexample);
        ASSERT_EQ(verifier.prove_method_preserves_invariants(*scope_type.value(), "if_shadow").status,
                  ActiveProofStatus::Counterexample);
    }

    // 2. Non-scalar kTypeBytes field: writing i64(42) -> Counterexample, copy_all -> Proven
    {
        ActiveTypeDef bytes_def;
        bytes_def.name = "z3.Blob";
        bytes_def.version = "1";
        bytes_def.fields.push_back(FieldSpec{"head", kTypeBytes, true, {}, {}, {}, {}, {}});
        {
            AstBuilder b;
            b.add_root(b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build());
            bytes_def.methods.push_back(ActiveMethodDef{"keep_bytes", nullptr, std::make_shared<AstModule>(b.build_mutable()), ""});
        }
        {
            AstBuilder b;
            NodeId bad = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                             .attr("key", Value::from_string("head"))
                             .child(b.node(op("core.literal.i64"), NodeCategory::Expr)
                                        .attr("value", Value::from_i64(42))
                                        .build())
                             .build();
            b.add_root(bad);
            bytes_def.methods.push_back(ActiveMethodDef{"corrupt_bytes_with_i64", nullptr, std::make_shared<AstModule>(b.build_mutable()), ""});
        }
        auto bytes_type = ActiveType::compile(bytes_def);
        ASSERT_TRUE(bytes_type.ok());
        ASSERT_TRUE(verifier.prove_method_preserves_invariants(*bytes_type.value(), "keep_bytes").is_proven());
        ASSERT_EQ(verifier.prove_method_preserves_invariants(*bytes_type.value(), "corrupt_bytes_with_i64").status,
                  ActiveProofStatus::Counterexample);
    }

    // 3. Direct core.literal.null into required kTypeString field -> Counterexample;
    //    core.literal.null inside compound expression -> Unknown (fail-closed).
    {
        ActiveTypeDef null_def;
        null_def.name = "z3.NullCheck";
        null_def.version = "1";
        null_def.fields.push_back(FieldSpec{"label", kTypeString, true, {}, {}, {}, {}, {}});
        {
            AstBuilder b;
            NodeId set_null = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                                  .attr("key", Value::from_string("label"))
                                  .child(b.node(op("core.literal.null"), NodeCategory::Expr).build())
                                  .build();
            b.add_root(set_null);
            null_def.methods.push_back(ActiveMethodDef{"null_out", nullptr, std::make_shared<AstModule>(b.build_mutable()), ""});
        }
        {
            AstBuilder b;
            NodeId cmp_null = b.node(op("core.cmp.neq"), NodeCategory::Expr)
                                  .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                             .attr("path", Value::from_string("label"))
                                             .build())
                                  .child(b.node(op("core.literal.null"), NodeCategory::Expr).build())
                                  .build();
            NodeId if_s = b.node(op("core.control.if"), NodeCategory::Stmt)
                              .child(cmp_null)
                              .child(b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build())
                              .child(b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build())
                              .build();
            b.add_root(if_s);
            null_def.methods.push_back(ActiveMethodDef{"compound_null", nullptr, std::make_shared<AstModule>(b.build_mutable()), ""});
        }
        auto null_type = ActiveType::compile(null_def);
        ASSERT_TRUE(null_type.ok());
        ASSERT_EQ(verifier.prove_method_preserves_invariants(*null_type.value(), "null_out").status,
                  ActiveProofStatus::Counterexample);
        auto cn_res = verifier.prove_method_preserves_invariants(*null_type.value(), "compound_null");
        ASSERT_EQ(cn_res.status, ActiveProofStatus::Unknown);
        ASSERT_FALSE(cn_res.is_proven());
        ASSERT_FALSE(cn_res.exact);
    }

    // 4. Optional field propagation: set("req", get("opt")) -> Counterexample when opt is absent;
    //    set("req", ite(has("opt"), get("opt"), "fallback")) -> Proven!
    {
        ActiveTypeDef opt_def;
        opt_def.name = "z3.OptCopy";
        opt_def.version = "1";
        opt_def.fields.push_back(FieldSpec{"req", kTypeString, true, {}, {}, {}, {}, {}});
        opt_def.fields.push_back(FieldSpec{"opt", kTypeString, false, {}, {}, {}, {}, {}});
        {
            AstBuilder b;
            NodeId s = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("req"))
                           .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                      .attr("path", Value::from_string("opt"))
                                      .build())
                           .build();
            b.add_root(s);
            opt_def.methods.push_back(ActiveMethodDef{"unsafe_copy_opt", nullptr, std::make_shared<AstModule>(b.build_mutable()), ""});
        }
        {
            AstBuilder b;
            NodeId val = b.node(op("core.logic.ite"), NodeCategory::Expr)
                             .child(b.node(op("lite3.lens.has"), NodeCategory::Expr)
                                        .attr("path", Value::from_string("opt"))
                                        .build())
                             .child(b.node(op("lite3.lens.get"), NodeCategory::Expr)
                                        .attr("path", Value::from_string("opt"))
                                        .build())
                             .child(b.node(op("core.literal.str"), NodeCategory::Expr)
                                        .attr("value", Value::from_string("fallback"))
                                        .build())
                             .build();
            NodeId s = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("req"))
                           .child(val)
                           .build();
            b.add_root(s);
            opt_def.methods.push_back(ActiveMethodDef{"safe_copy_opt", nullptr, std::make_shared<AstModule>(b.build_mutable()), ""});
        }
        auto opt_type = ActiveType::compile(opt_def);
        ASSERT_TRUE(opt_type.ok());
        ASSERT_EQ(verifier.prove_method_preserves_invariants(*opt_type.value(), "unsafe_copy_opt").status,
                  ActiveProofStatus::Counterexample);
        ASSERT_TRUE(verifier.prove_method_preserves_invariants(*opt_type.value(), "safe_copy_opt").is_proven());
    }

    // 5. Dotted key set("meta.region", "us") on nested FieldSpec{"meta.region", required=true}
    //    must NOT return Proven!
    {
        ActiveTypeDef dot_def;
        dot_def.name = "z3.Nested";
        dot_def.version = "1";
        dot_def.fields.push_back(FieldSpec{"meta.region", kTypeString, true, {}, {}, {}, {}, {}});
        {
            AstBuilder b;
            NodeId s = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("meta.region"))
                           .child(b.node(op("core.literal.str"), NodeCategory::Expr)
                                      .attr("value", Value::from_string("us"))
                                      .build())
                           .build();
            b.add_root(s);
            dot_def.methods.push_back(ActiveMethodDef{"flat_set_dotted", nullptr, std::make_shared<AstModule>(b.build_mutable()), ""});
        }
        auto dot_type = ActiveType::compile(dot_def);
        ASSERT_TRUE(dot_type.ok());
        auto dot_res = verifier.prove_method_preserves_invariants(*dot_type.value(), "flat_set_dotted");
        ASSERT_FALSE(dot_res.is_proven());
        ASSERT_EQ(dot_res.status, ActiveProofStatus::Unknown);
        ASSERT_FALSE(dot_res.exact);
    }

    // 6. SymbolicActiveEnv::ctx_field("role") with default arg (kTypeAny) preserves inferred kTypeString sort!
    {
        ActiveTypeDef ctx_def;
        ctx_def.name = "z3.CtxDefault";
        ctx_def.version = "1";
        ctx_def.fields.push_back(FieldSpec{"owner", kTypeString, true, {}, {}, {}, {}, {}});
        // Invariant: ctx_get("role") == "admin"
        {
            AstBuilder b;
            NodeId eq = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                            .child(b.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                                       .attr("path", Value::from_string("role"))
                                       .build())
                            .child(b.node(op("core.literal.str"), NodeCategory::Expr)
                                       .attr("value", Value::from_string("admin"))
                                       .build())
                            .build();
            b.add_root(eq);
            ctx_def.invariants.emplace_back("admin_only", std::make_shared<AstModule>(b.build_mutable()));
        }
        auto ctx_type = ActiveType::compile(ctx_def);
        ASSERT_TRUE(ctx_type.ok());
        auto res = verifier.prove_invariant_implies(*ctx_type.value(), [](SymbolicActiveEnv& env) {
            // Default parameter (no explicit kTypeString) MUST return existing String sort ctx.role!
            z3::expr role = env.ctx_field("role");
            return role == env.z3_ctx().string_val("admin");
        });
        ASSERT_TRUE(res.is_proven());
    }
}
