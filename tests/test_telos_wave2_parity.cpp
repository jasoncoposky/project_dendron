#include "dendron/ast.hpp"
#include "dendron/bytecode.hpp"
#include "dendron/dialects.hpp"
#include "dendron/engine.hpp"
#include "dendron/pass.hpp"
#include "dendron/schema.hpp"
#include "dendron/validator.hpp"
#include "dendron/value.hpp"
#include "test_main.hpp"

#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include <bit>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <vector>

using namespace dendron;

#ifdef DENDRON_USE_TELOS
TEST(wave2_value_pod_layout_and_compare) {
    // Verify Value's 24-byte native layout matches dendron_vm's zero-copy offsets
    Value vi = Value::from_i64(0x1122334455667788LL);
    uint8_t raw[24];
    std::memcpy(raw, &vi, 24);
    uint64_t w0 = 0;
    std::memcpy(&w0, raw, 8);
    ASSERT_EQ(w0, 0x1122334455667788ULL);
    ASSERT_EQ(raw[16], static_cast<uint8_t>(ValueTag::Int64));

    Value vb = Value::from_bool(true);
    std::memcpy(raw, &vb, 24);
    ASSERT_EQ(raw[0], 1u);
    ASSERT_EQ(raw[16], static_cast<uint8_t>(ValueTag::Bool));

    // Scalar comparisons including NaN and i64/f64 promotion
    const uint64_t nan_bits = std::bit_cast<uint64_t>(std::numeric_limits<double>::quiet_NaN());
    const uint64_t f3_bits = std::bit_cast<uint64_t>(3.0);
    ASSERT_EQ(dendron_pod_compare_scalar(3, nan_bits, 3, nan_bits, 0), 0);  // NaN == NaN is false
    ASSERT_EQ(dendron_pod_compare_scalar(3, nan_bits, 3, nan_bits, 1), 1);  // NaN != NaN is true
    ASSERT_EQ(dendron_pod_compare_scalar(3, nan_bits, 3, f3_bits, 2), 0);   // NaN < 3.0 is false
    ASSERT_EQ(dendron_pod_compare_scalar(2, 3ULL, 3, f3_bits, 0), 1);       // 3 == 3.0 is true
    ASSERT_EQ(dendron_pod_compare_scalar(2, 2ULL, 3, f3_bits, 2), 1);       // 2 < 3.0 is true
    ASSERT_EQ(dendron_pod_compare_scalar(4, 0ULL, 4, 0ULL, 0), -1);         // StringView -> -1

    // Byte comparisons and prefix
    const char* s1 = "alpha";
    const char* s2 = "alphabet";
    telos_slice_u8 sl1{reinterpret_cast<const uint8_t*>(s1), 5};
    telos_slice_u8 sl2{reinterpret_cast<const uint8_t*>(s2), 8};
    ASSERT_EQ(dendron_pod_compare_bytes(sl1, sl2, 2), 1);  // "alpha" < "alphabet"
    ASSERT_EQ(dendron_pod_compare_bytes(sl2, sl1, 4), 1);  // "alphabet" > "alpha"
    ASSERT_EQ(dendron_pod_starts_with(sl2, sl1), 1);
    ASSERT_EQ(dendron_pod_starts_with(sl1, sl2), 0);
}

TEST(wave2_validator_structure_edge_cases) {
    // Cycle: 0 -> 1 -> 0
    uint32_t coff[2] = {0, 1};
    uint32_t ccnt[2] = {1, 1};
    uint32_t aoff[2] = {0, 0};
    uint32_t acnt[2] = {0, 0};
    uint32_t children[2] = {1, 0};
    uint32_t roots[1] = {0};
    uint8_t color[2] = {};
    uint32_t sh[2] = {}, sid[8] = {}, snx[8] = {}, sdp[8] = {}, po[2] = {}, meta[2] = {};

    int32_t rc = dendron_validate_ast_structure(
        {coff, 2}, {ccnt, 2}, {aoff, 2}, {acnt, 2},
        {children, 2}, 0, {roots, 1}, 100, 64,
        {color, 2}, {sh, 2}, {sid, 8}, {snx, 8}, {sdp, 8}, {po, 2}, {meta, 2});
    ASSERT_EQ(rc, static_cast<int32_t>(ErrorCode::CycleDetected));

    // Integer overflow in child_offset + child_count (0xFFFFFFFF + 2)
    coff[0] = 0xFFFFFFFFu;
    ccnt[0] = 2u;
    rc = dendron_validate_ast_structure(
        {coff, 2}, {ccnt, 2}, {aoff, 2}, {acnt, 2},
        {children, 2}, 0, {roots, 1}, 100, 64,
        {color, 2}, {sh, 2}, {sid, 8}, {snx, 8}, {sdp, 8}, {po, 2}, {meta, 2});
    ASSERT_EQ(rc, static_cast<int32_t>(ErrorCode::InvalidNodeId));

    // Valid diamond DAG: 0 -> (1, 2), 1 -> 3, 2 -> 3
    uint32_t d_coff[4] = {0, 2, 3, 4};
    uint32_t d_ccnt[4] = {2, 1, 1, 0};
    uint32_t d_aoff[4] = {0, 0, 0, 0};
    uint32_t d_acnt[4] = {0, 0, 0, 0};
    uint32_t d_ch[4] = {1, 2, 3, 3};
    uint8_t d_col[4] = {};
    uint32_t d_sh[4] = {}, d_po[4] = {};
    rc = dendron_validate_ast_structure(
        {d_coff, 4}, {d_ccnt, 4}, {d_aoff, 4}, {d_acnt, 4},
        {d_ch, 4}, 0, {roots, 1}, 100, 3,
        {d_col, 4}, {d_sh, 4}, {sid, 8}, {snx, 8}, {sdp, 8}, {d_po, 4}, {meta, 2});
    ASSERT_EQ(rc, 0);
    ASSERT_EQ(meta[0], 4u);
    ASSERT_EQ(d_po[0], 3u);
    ASSERT_EQ(d_po[3], 0u);

    // Same diamond with max_depth=2 must fail DepthLimitExceeded
    rc = dendron_validate_ast_structure(
        {d_coff, 4}, {d_ccnt, 4}, {d_aoff, 4}, {d_acnt, 4},
        {d_ch, 4}, 0, {roots, 1}, 100, 2,
        {d_col, 4}, {d_sh, 4}, {sid, 8}, {snx, 8}, {sdp, 8}, {d_po, 4}, {meta, 2});
    ASSERT_EQ(rc, static_cast<int32_t>(ErrorCode::DepthLimitExceeded));
}

TEST(wave2_bc_verify_rejects_corrupt_instructions) {
    Instruction bad_jmp{ByteOp::Jmp, 0, 0, 5};  // out-of-bounds target
    ASSERT_NE(dendron_bc_verify_program(
                  {reinterpret_cast<const uint8_t*>(&bad_jmp), 8}, 0, 0, 0),
              0);

    Instruction bad_const{ByteOp::LoadConst, 0, 3, 0};  // const_count == 1
    ASSERT_NE(dendron_bc_verify_program(
                  {reinterpret_cast<const uint8_t*>(&bad_const), 8}, 1, 0, 0),
              0);

    Instruction bad_host{ByteOp::CallHostExpr, 0, 0, 0};  // host_expr_count == 0
    ASSERT_NE(dendron_bc_verify_program(
                  {reinterpret_cast<const uint8_t*>(&bad_host), 8}, 0, 0, 0),
              0);

    Instruction good_prog[2] = {
        {ByteOp::LoadConst, 0, 0, 0},
        {ByteOp::Return, 1, 0, 0},
    };
    ASSERT_EQ(dendron_bc_verify_program(
                  {reinterpret_cast<const uint8_t*>(good_prog), 16}, 1, 0, 0),
              0);
}
#endif

TEST(wave2_vm_differential_loop_and_arith) {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto schema_res = reg.freeze();
    ASSERT_TRUE(schema_res.ok());
    auto schema = schema_res.value();
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);

    auto op = [&](std::string_view name) {
        auto id = schema->find_op(name);
        assert(id.has_value());
        return *id;
    };

    // Build AST: sum 1..64 in a core.control.for_each loop and compare VM vs tree-walk ExecutionEngine
    AstBuilder b;
    ValueListEntries elems;
    elems.reserve(64);
    for (int64_t i = 1; i <= 64; ++i) {
        elems.push_back(Value::from_i64(i));
    }

    NodeId zero = b.node(op("core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(0)).build();
    NodeId init_acc = b.node(op("core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string("acc")).child(zero).build();
    NodeId list_lit = b.node(op("core.literal.list"), NodeCategory::Expr).attr("value", Value::from_list(std::move(elems))).build();
    NodeId load_acc = b.node(op("core.control.var"), NodeCategory::Expr).attr("name", Value::from_string("acc")).build();
    NodeId load_x = b.node(op("core.control.var"), NodeCategory::Expr).attr("name", Value::from_string("x")).build();
    NodeId sum_expr = b.node(op("core.arith.add"), NodeCategory::Expr).child(load_acc).child(load_x).build();
    NodeId store_acc = b.node(op("core.control.let"), NodeCategory::Stmt).attr("name", Value::from_string("acc")).child(sum_expr).build();
    NodeId loop = b.node(op("core.control.for_each"), NodeCategory::Stmt).attr("var", Value::from_string("x")).child(list_lit).child(store_acc).build();
    NodeId ret_acc = b.node(op("core.control.var"), NodeCategory::Expr).attr("name", Value::from_string("acc")).build();
    NodeId ret_stmt = b.node(op("core.control.return"), NodeCategory::Stmt).child(ret_acc).build();
    NodeId seq = b.node(op("core.control.seq"), NodeCategory::Stmt).child(init_acc).child(loop).child(ret_stmt).build();
    b.add_root(seq);

    PassManager pm;
    pm.enable_bind_locals(true);
    auto sealed = pm.run(b.build_mutable(), *schema);
    ASSERT_TRUE(sealed.ok());
    auto mod_sp = sealed.value();

    auto prog_res = compile_bytecode(mod_sp, seq, *schema, engine);
    ASSERT_TRUE(prog_res.ok());

    EvalFrame f_tree, f_vm;
    HostContext host;
    auto r_tree = engine.exec(*mod_sp, seq, f_tree, host);
    auto r_vm = BytecodeVM::run(*prog_res.value(), f_vm, host);

    ASSERT_TRUE(r_tree.ok());
    ASSERT_TRUE(r_vm.ok());
    ASSERT_EQ(r_tree.value.as_i64(), r_vm.value.as_i64());

    // Also verify nested arithmetic expression + comparison + ite matches tree-walker bit-for-bit
    AstBuilder b2;
    NodeId n10 = b2.node(op("core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(10)).build();
    NodeId n32 = b2.node(op("core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(32)).build();
    NodeId add1 = b2.node(op("core.arith.add"), NodeCategory::Expr).child(n10).child(n32).build();
    NodeId n2 = b2.node(op("core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(2)).build();
    NodeId mul1 = b2.node(op("core.arith.mul"), NodeCategory::Expr).child(add1).child(n2).build();
    NodeId n80 = b2.node(op("core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(80)).build();
    NodeId gt1 = b2.node(op("core.cmp.gt"), NodeCategory::Expr).child(mul1).child(n80).build();
    NodeId n100 = b2.node(op("core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(100)).build();
    NodeId sub1 = b2.node(op("core.arith.sub"), NodeCategory::Expr).child(n100).child(mul1).build();
    NodeId ite = b2.node(op("core.logic.ite"), NodeCategory::Expr).child(gt1).child(sub1).child(n80).build();
    b2.add_root(ite);

    auto sealed2 = pm.run(b2.build_mutable(), *schema);
    ASSERT_TRUE(sealed2.ok());
    auto prog2 = compile_bytecode(sealed2.value(), ite, *schema, engine);
    ASSERT_TRUE(prog2.ok());
    EvalFrame f2_tree, f2_vm;
    auto r2_tree = engine.eval(*sealed2.value(), ite, f2_tree, host);
    auto r2_vm = BytecodeVM::run(*prog2.value(), f2_vm, host);
    ASSERT_TRUE(r2_tree.ok());
    ASSERT_TRUE(r2_vm.ok());
    ASSERT_EQ(r2_tree.value.as_i64(), 16);
    ASSERT_EQ(r2_vm.value.as_i64(), 16);
}
