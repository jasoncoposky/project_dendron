#include "dendron/ast.hpp"
#include "dendron/dialects.hpp"
#include "dendron/pass.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/value.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <string_view>

namespace {

using namespace dendron;

#define DEMO_CHECK(cond)                                                          \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "SMT demo check failed at %s:%d: %s\n", __FILE__, \
                         __LINE__, #cond);                                        \
            std::exit(1);                                                         \
        }                                                                         \
    } while (0)

constexpr uint32_t kHashNameAttr = djb2_hash("name");
constexpr uint32_t kHashValueAttr = djb2_hash("value");

void register_insight_smt_dialect(SchemaRegistry& reg) {
    auto d = reg.dialect("insight.smt", 1);

    d.op("insight.smt.ident", NodeCategory::Expr)
        .attr("name", kTypeString, true)
        .attr("type", kTypeString, false)
        .returns(kTypeAny)
        .description("Symbolic SMT identifier")
        .tag("smt");
}

void emit_smtlib2_impl(const AstModule& mod,
                       const Schema& schema,
                       NodeId id,
                       std::string& out) {
    NodeView nv(&mod, id);
    DEMO_CHECK(nv.valid());

    const std::string_view op = schema.op_def(nv.op()).name;
    const auto children = nv.children();

    if (op == "insight.smt.ident") {
        const AttrEntry* name = nv.find_attr_hashed(kHashNameAttr, "name");
        DEMO_CHECK(name != nullptr && name->value.type_id() == kTypeString);
        const std::string_view sv = name->value.as_string_view();
        out.append(sv.data(), sv.size());
        return;
    }

    if (op == "core.literal.bool") {
        const AttrEntry* val = nv.find_attr_hashed(kHashValueAttr, "value");
        DEMO_CHECK(val != nullptr && val->value.type_id() == kTypeBool);
        out.append(val->value.as_bool() ? "true" : "false");
        return;
    }

    if (op == "core.literal.i64") {
        const AttrEntry* val = nv.find_attr_hashed(kHashValueAttr, "value");
        DEMO_CHECK(val != nullptr && val->value.type_id() == kTypeInt64);
        const int64_t v = val->value.as_i64();
        if (v < 0) {
            out.append("(- ");
            const uint64_t mag = uint64_t{0} - static_cast<uint64_t>(v);
            out.append(std::to_string(mag));
            out.push_back(')');
        } else {
            out.append(std::to_string(v));
        }
        return;
    }

    if (op == "core.literal.str") {
        const AttrEntry* val = nv.find_attr_hashed(kHashValueAttr, "value");
        DEMO_CHECK(val != nullptr && val->value.type_id() == kTypeString);
        out.push_back('"');
        const std::string_view sv = val->value.as_string_view();
        out.append(sv.data(), sv.size());
        out.push_back('"');
        return;
    }

    if (op == "core.cmp.neq") {
        DEMO_CHECK(children.size() == 2);
        out.append("(not (= ");
        emit_smtlib2_impl(mod, schema, children[0], out);
        out.push_back(' ');
        emit_smtlib2_impl(mod, schema, children[1], out);
        out.append("))");
        return;
    }

    std::string_view smt_op;
    if (op == "core.logic.all_of") {
        smt_op = "and";
    } else if (op == "core.logic.any_of") {
        smt_op = "or";
    } else if (op == "core.logic.not") {
        smt_op = "not";
    } else if (op == "core.cmp.eq") {
        smt_op = "=";
    } else if (op == "core.cmp.lt") {
        smt_op = "<";
    } else if (op == "core.cmp.lte") {
        smt_op = "<=";
    } else if (op == "core.cmp.gt") {
        smt_op = ">";
    } else if (op == "core.cmp.gte") {
        smt_op = ">=";
    } else if (op == "core.arith.add") {
        smt_op = "+";
    } else if (op == "core.arith.sub") {
        smt_op = "-";
    } else if (op == "core.arith.mul") {
        smt_op = "*";
    } else if (op == "core.arith.div") {
        smt_op = "div";
    } else if (op == "core.arith.neg") {
        smt_op = "-";
    } else {
        DEMO_CHECK(false && "Unsupported op in SMT-LIB2 lowering");
    }

    out.push_back('(');
    out.append(smt_op.data(), smt_op.size());
    for (NodeId cid : children) {
        out.push_back(' ');
        emit_smtlib2_impl(mod, schema, cid, out);
    }
    out.push_back(')');
}

std::string lower_to_smtlib2(const AstModule& mod, const Schema& schema, NodeId root) {
    std::string out;
    emit_smtlib2_impl(mod, schema, root, out);
    return out;
}

}  // namespace

int main() {
    // 1. Register core.literal, core.logic, core.cmp, core.arith + insight.smt@1.
    SchemaRegistry reg;
    register_core_literal(reg);
    register_core_logic(reg);
    register_core_cmp(reg);
    register_core_arith(reg);
    register_insight_smt_dialect(reg);

    auto schema_res = reg.freeze();
    DEMO_CHECK(schema_res.ok());
    const std::shared_ptr<const Schema> schema = schema_res.value();

    const OpId op_i64 = *schema->find_op("core.literal.i64");
    const OpId op_all_of = *schema->find_op("core.logic.all_of");
    const OpId op_not = *schema->find_op("core.logic.not");
    const OpId op_gt = *schema->find_op("core.cmp.gt");
    const OpId op_eq = *schema->find_op("core.cmp.eq");
    const OpId op_add = *schema->find_op("core.arith.add");
    const OpId op_ident = *schema->find_op("insight.smt.ident");

    PassManager pm;
    pm.add_transform(&constant_fold);

    // 2. Branch condition #1: ((x + (2 + 3)) > 10) && flag
    {
        AstBuilder b;
        b.set_schema_fingerprint(schema->fingerprint());

        const NodeId id_x = b.node(op_ident, NodeCategory::Expr)
                                .attr("name", Value::from_string_view("x"))
                                .attr("type", Value::from_string_view("Int"))
                                .build();
        const NodeId lit_2 = b.node(op_i64, NodeCategory::Expr)
                                 .attr("value", Value::from_i64(2))
                                 .build();
        const NodeId lit_3 = b.node(op_i64, NodeCategory::Expr)
                                 .attr("value", Value::from_i64(3))
                                 .build();
        const NodeId add_const = b.node(op_add, NodeCategory::Expr)
                                     .child(lit_2)
                                     .child(lit_3)
                                     .build();
        const NodeId add_x = b.node(op_add, NodeCategory::Expr)
                                 .child(id_x)
                                 .child(add_const)
                                 .build();
        const NodeId lit_10 = b.node(op_i64, NodeCategory::Expr)
                                  .attr("value", Value::from_i64(10))
                                  .build();
        const NodeId gt_expr = b.node(op_gt, NodeCategory::Expr)
                                   .child(add_x)
                                   .child(lit_10)
                                   .build();
        const NodeId id_flag = b.node(op_ident, NodeCategory::Expr)
                                   .attr("name", Value::from_string_view("flag"))
                                   .attr("type", Value::from_string_view("Bool"))
                                   .build();
        const NodeId root = b.node(op_all_of, NodeCategory::Expr)
                                .child(gt_expr)
                                .child(id_flag)
                                .build();
        b.add_root(root);

        AstModule raw_mod = b.build_mutable();
        const size_t raw_node_count = raw_mod.nodes.size();

        auto folded_res = pm.run(raw_mod, *schema);
        DEMO_CHECK(folded_res.ok());
        const std::shared_ptr<const AstModule> folded_mod = folded_res.value();

        // Constant folding collapsed (2 + 3) -> 5, reducing 9 nodes to 7.
        DEMO_CHECK(folded_mod->nodes.size() < raw_node_count);

        const std::string smt1 = lower_to_smtlib2(*folded_mod, *schema, folded_mod->roots[0]);
        DEMO_CHECK(smt1 == "(and (> (+ x 5) 10) flag)");

        std::printf("smt_lowering_demo [1]: %s (nodes %zu -> %zu)\n",
                    smt1.c_str(), raw_node_count, folded_mod->nodes.size());
    }

    // 3. Branch condition #2: not(y == 0)
    {
        AstBuilder b;
        b.set_schema_fingerprint(schema->fingerprint());

        const NodeId id_y = b.node(op_ident, NodeCategory::Expr)
                                .attr("name", Value::from_string_view("y"))
                                .attr("type", Value::from_string_view("Int"))
                                .build();
        const NodeId lit_0 = b.node(op_i64, NodeCategory::Expr)
                                 .attr("value", Value::from_i64(0))
                                 .build();
        const NodeId eq_expr = b.node(op_eq, NodeCategory::Expr)
                                   .child(id_y)
                                   .child(lit_0)
                                   .build();
        const NodeId root = b.node(op_not, NodeCategory::Expr)
                                .child(eq_expr)
                                .build();
        b.add_root(root);

        auto sealed_res = pm.run(b.build_mutable(), *schema);
        DEMO_CHECK(sealed_res.ok());
        const std::shared_ptr<const AstModule> mod2 = sealed_res.value();

        const std::string smt2 = lower_to_smtlib2(*mod2, *schema, mod2->roots[0]);
        DEMO_CHECK(smt2 == "(not (= y 0))");

        std::printf("smt_lowering_demo [2]: %s\n", smt2.c_str());
    }

    std::printf("smt_lowering_demo: PASS\n");
    return 0;
}
