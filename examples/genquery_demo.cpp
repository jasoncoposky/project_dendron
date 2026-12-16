#include "dendron/ast.hpp"
#include "dendron/dialects.hpp"
#include "dendron/engine.hpp"
#include "dendron/pass.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/value.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace dendron;

#define DEMO_CHECK(cond)                                                               \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::fprintf(stderr, "GenQuery demo check failed at %s:%d: %s\n", __FILE__, \
                         __LINE__, #cond);                                             \
            std::exit(1);                                                              \
        }                                                                              \
    } while (0)

constexpr uint16_t kHostSlotRow = 0;
constexpr uint32_t kHashNameAttr = djb2_hash("name");
constexpr uint32_t kHashValueAttr = djb2_hash("value");

struct CandidateRow {
    int64_t id = 0;
    std::string_view coll;
    std::string_view name;
    int64_t size = 0;
    std::string_view tier;
};

// Zero-allocation iterative SQL LIKE matcher supporting '%' (0+ chars) and '_' (any 1 char).
bool sql_like_match(std::string_view str, std::string_view pattern) noexcept {
    size_t si = 0;
    size_t pi = 0;
    size_t star_pi = std::string_view::npos;
    size_t star_si = 0;

    while (si < str.size()) {
        if (pi < pattern.size() && (pattern[pi] == '_' || pattern[pi] == str[si])) {
            ++si;
            ++pi;
        } else if (pi < pattern.size() && pattern[pi] == '%') {
            star_pi = pi++;
            star_si = si;
        } else if (star_pi != std::string_view::npos) {
            pi = star_pi + 1;
            si = ++star_si;
        } else {
            return false;
        }
    }
    while (pi < pattern.size() && pattern[pi] == '%') {
        ++pi;
    }
    return pi == pattern.size();
}

void register_lithos_genquery_dialect(SchemaRegistry& reg) {
    auto d = reg.dialect("lithos.genquery", 1);

    d.op("lithos.genquery.col", NodeCategory::Expr)
        .attr("name", kTypeString, true)
        .returns(kTypeAny)
        .description("Read a column value from the current CandidateRow")
        .tag("genquery");

    d.op("lithos.genquery.like", NodeCategory::Expr)
        .child("str", NodeCategory::Expr, kTypeString)
        .child("pattern", NodeCategory::Expr, kTypeString)
        .returns(kTypeBool)
        .description("SQL LIKE wildcard match (% and _)")
        .tag("genquery");
}

Value handle_col(ExecContext& ctx, NodeView node) {
    const AttrEntry* name_attr = node.find_attr_hashed(kHashNameAttr, "name");
    if (name_attr == nullptr || name_attr->value.type_id() != kTypeString) {
        ctx.set_error(ErrorCode::MissingRequiredAttr, node.id());
        return Value::null();
    }
    const auto* row = ctx.host().get<const CandidateRow>(kHostSlotRow);
    if (row == nullptr) {
        ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
        return Value::null();
    }

    const std::string_view col = name_attr->value.as_string_view();
    if (col == "coll") return Value::from_string_view(row->coll);
    if (col == "name") return Value::from_string_view(row->name);
    if (col == "size") return Value::from_i64(row->size);
    if (col == "tier") return Value::from_string_view(row->tier);
    return Value::null();
}

Value handle_like(ExecContext& ctx, NodeView node) {
    const auto children = node.children();
    if (children.size() < 2) {
        ctx.set_error(ErrorCode::ArityMismatch, node.id());
        return Value::null();
    }
    Value s = ctx.eval_expr(children[0]);
    if (ctx.has_error()) return Value::null();
    Value pat = ctx.eval_expr(children[1]);
    if (ctx.has_error()) return Value::null();

    if (s.type_id() != kTypeString || pat.type_id() != kTypeString) {
        ctx.set_error(ErrorCode::TypeMismatch, node.id());
        return Value::null();
    }
    return Value::from_bool(sql_like_match(s.as_string_view(), pat.as_string_view()));
}

void register_genquery_handlers(ExecutionEngine& engine, const Schema& schema) {
    engine.bind_expr(*schema.find_op("lithos.genquery.col"), &handle_col);
    engine.bind_expr(*schema.find_op("lithos.genquery.like"), &handle_like);
}

struct PushdownHints {
    std::optional<std::string> exact_coll;
    std::optional<int64_t> min_size;
    std::vector<NodeId> residual_predicates;
};

std::optional<std::string_view> match_col_name(const AstModule& mod,
                                               NodeId id,
                                               OpId op_col) noexcept {
    NodeView nv(&mod, id);
    if (!nv.valid() || nv.op() != op_col) {
        return std::nullopt;
    }
    const AttrEntry* attr = nv.find_attr_hashed(kHashNameAttr, "name");
    if (attr == nullptr || attr->value.type_id() != kTypeString) {
        return std::nullopt;
    }
    return attr->value.as_string_view();
}

std::optional<std::string_view> match_str_lit(const AstModule& mod,
                                              NodeId id,
                                              OpId op_str) noexcept {
    NodeView nv(&mod, id);
    if (!nv.valid() || nv.op() != op_str) {
        return std::nullopt;
    }
    const AttrEntry* attr = nv.find_attr_hashed(kHashValueAttr, "value");
    if (attr == nullptr || attr->value.type_id() != kTypeString) {
        return std::nullopt;
    }
    return attr->value.as_string_view();
}

std::optional<int64_t> match_i64_lit(const AstModule& mod,
                                     NodeId id,
                                     OpId op_i64) noexcept {
    NodeView nv(&mod, id);
    if (!nv.valid() || nv.op() != op_i64) {
        return std::nullopt;
    }
    const AttrEntry* attr = nv.find_attr_hashed(kHashValueAttr, "value");
    if (attr == nullptr || attr->value.type_id() != kTypeInt64) {
        return std::nullopt;
    }
    return attr->value.as_i64();
}

// Pass 1 (Analysis Pass): Extract top-level indexable conjuncts for catalog pushdown.
PushdownHints extract_pushdown_hints(const AstModule& mod, const Schema& schema) {
    PushdownHints hints;
    if (mod.roots.empty()) {
        return hints;
    }

    const OpId op_all_of = *schema.find_op("core.logic.all_of");
    const OpId op_eq = *schema.find_op("core.cmp.eq");
    const OpId op_gte = *schema.find_op("core.cmp.gte");
    const OpId op_str = *schema.find_op("core.literal.str");
    const OpId op_i64 = *schema.find_op("core.literal.i64");
    const OpId op_col = *schema.find_op("lithos.genquery.col");

    std::vector<NodeId> conjuncts;
    NodeView root(&mod, mod.roots[0]);
    if (root.op() == op_all_of) {
        for (NodeId cid : root.children()) {
            conjuncts.push_back(cid);
        }
    } else {
        conjuncts.push_back(mod.roots[0]);
    }

    for (NodeId cid : conjuncts) {
        NodeView pred(&mod, cid);
        bool pushed_down = false;

        if (pred.op() == op_eq && pred.children().size() == 2) {
            const NodeId lhs = pred.children()[0];
            const NodeId rhs = pred.children()[1];
            if (auto col = match_col_name(mod, lhs, op_col); col && *col == "coll") {
                if (auto val = match_str_lit(mod, rhs, op_str)) {
                    if (!hints.exact_coll.has_value() || *hints.exact_coll == *val) {
                        hints.exact_coll = std::string(*val);
                        pushed_down = true;
                    }
                }
            } else if (auto col_r = match_col_name(mod, rhs, op_col); col_r && *col_r == "coll") {
                if (auto val = match_str_lit(mod, lhs, op_str)) {
                    if (!hints.exact_coll.has_value() || *hints.exact_coll == *val) {
                        hints.exact_coll = std::string(*val);
                        pushed_down = true;
                    }
                }
            }
        } else if (pred.op() == op_gte && pred.children().size() == 2) {
            const NodeId lhs = pred.children()[0];
            const NodeId rhs = pred.children()[1];
            if (auto col = match_col_name(mod, lhs, op_col); col && *col == "size") {
                if (auto val = match_i64_lit(mod, rhs, op_i64)) {
                    if (!hints.min_size.has_value() || *val > *hints.min_size) {
                        hints.min_size = *val;
                    }
                    pushed_down = true;
                }
            }
        }

        if (!pushed_down) {
            hints.residual_predicates.push_back(cid);
        }
    }

    return hints;
}

}  // namespace

int main() {
    // 1. Register core.literal, core.logic, core.cmp + lithos.genquery@1.
    SchemaRegistry reg;
    register_core_literal(reg);
    register_core_logic(reg);
    register_core_cmp(reg);
    register_lithos_genquery_dialect(reg);

    auto schema_res = reg.freeze();
    DEMO_CHECK(schema_res.ok());
    const std::shared_ptr<const Schema> schema = schema_res.value();

    // 2. Build query AST:
    //    AND(col("coll") == "/zone/proj",
    //        col("size") >= 100,
    //        OR(like(col("name"), "%.bam"), col("tier") == "hot"))
    const OpId op_all_of = *schema->find_op("core.logic.all_of");
    const OpId op_any_of = *schema->find_op("core.logic.any_of");
    const OpId op_eq = *schema->find_op("core.cmp.eq");
    const OpId op_gte = *schema->find_op("core.cmp.gte");
    const OpId op_str = *schema->find_op("core.literal.str");
    const OpId op_i64 = *schema->find_op("core.literal.i64");
    const OpId op_col = *schema->find_op("lithos.genquery.col");
    const OpId op_like = *schema->find_op("lithos.genquery.like");

    AstBuilder b;
    b.set_schema_fingerprint(schema->fingerprint());

    const NodeId col_coll = b.node(op_col, NodeCategory::Expr)
                                .attr("name", Value::from_string_view("coll"))
                                .build();
    const NodeId lit_coll = b.node(op_str, NodeCategory::Expr)
                                .attr("value", Value::from_string_view("/zone/proj"))
                                .build();
    const NodeId pred_coll = b.node(op_eq, NodeCategory::Expr)
                                 .child(col_coll)
                                 .child(lit_coll)
                                 .build();

    const NodeId col_size = b.node(op_col, NodeCategory::Expr)
                                .attr("name", Value::from_string_view("size"))
                                .build();
    const NodeId lit_size = b.node(op_i64, NodeCategory::Expr)
                                .attr("value", Value::from_i64(100))
                                .build();
    const NodeId pred_size = b.node(op_gte, NodeCategory::Expr)
                                 .child(col_size)
                                 .child(lit_size)
                                 .build();

    const NodeId col_name = b.node(op_col, NodeCategory::Expr)
                                .attr("name", Value::from_string_view("name"))
                                .build();
    const NodeId lit_pat = b.node(op_str, NodeCategory::Expr)
                               .attr("value", Value::from_string_view("%.bam"))
                               .build();
    const NodeId pred_like = b.node(op_like, NodeCategory::Expr)
                                 .child(col_name)
                                 .child(lit_pat)
                                 .build();

    const NodeId col_tier = b.node(op_col, NodeCategory::Expr)
                                .attr("name", Value::from_string_view("tier"))
                                .build();
    const NodeId lit_hot = b.node(op_str, NodeCategory::Expr)
                               .attr("value", Value::from_string_view("hot"))
                               .build();
    const NodeId pred_tier = b.node(op_eq, NodeCategory::Expr)
                                 .child(col_tier)
                                 .child(lit_hot)
                                 .build();

    const NodeId pred_or = b.node(op_any_of, NodeCategory::Expr)
                               .child(pred_like)
                               .child(pred_tier)
                               .build();

    const NodeId query_root = b.node(op_all_of, NodeCategory::Expr)
                                  .child(pred_coll)
                                  .child(pred_size)
                                  .child(pred_or)
                                  .build();
    b.add_root(query_root);

    // 3. Validate & seal via PassManager.
    PassManager pm;
    auto sealed_res = pm.run(b.build_mutable(), *schema);
    DEMO_CHECK(sealed_res.ok());
    const std::shared_ptr<const AstModule> mod = sealed_res.value();

    // 4. Pass 1: Extract pushdown hints.
    const PushdownHints hints = extract_pushdown_hints(*mod, *schema);
    DEMO_CHECK(hints.exact_coll.has_value());
    DEMO_CHECK(*hints.exact_coll == "/zone/proj");
    DEMO_CHECK(hints.min_size.has_value());
    DEMO_CHECK(*hints.min_size == 100);
    DEMO_CHECK(hints.residual_predicates.size() == 1);

    // 5. Pass 2: Filter CandidateRows with pushdown pre-filter + residual ExecutionEngine::eval.
    const std::vector<CandidateRow> rows = {
        {1, "/zone/proj", "sample1.bam", 512, "cold"},   // MATCH (coll, size, %.bam)
        {2, "/zone/other", "sample2.bam", 512, "hot"},   // NO (wrong coll)
        {3, "/zone/proj", "tiny.bam", 64, "hot"},        // NO (size < 100)
        {4, "/zone/proj", "variants.vcf", 200, "hot"},   // MATCH (coll, size, tier == hot)
        {5, "/zone/proj", "notes.txt", 300, "cold"},     // NO (residual OR false)
        {6, "/zone/proj", "aligned.bam", 100, "warm"},   // MATCH (boundary size == 100, %.bam)
    };

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    register_genquery_handlers(engine, *schema);

    std::vector<int64_t> matched_ids;
    std::vector<int64_t> full_eval_ids;
    EvalFrame frame;
    HostContext host;

    for (const CandidateRow& row : rows) {
        host.set(kHostSlotRow, &row);

        // Full-query evaluation for equivalence verification.
        frame.reset();
        ExecResult full_res = engine.eval(*mod, mod->roots[0], frame, host);
        DEMO_CHECK(full_res.ok());
        if (full_res.value.as_bool()) {
            full_eval_ids.push_back(row.id);
        }

        // Pushdown index pre-filter.
        if (hints.exact_coll.has_value() && row.coll != *hints.exact_coll) {
            continue;
        }
        if (hints.min_size.has_value() && row.size < *hints.min_size) {
            continue;
        }

        // Residual AST evaluation.
        bool residual_ok = true;
        for (NodeId res_pred : hints.residual_predicates) {
            frame.reset();
            ExecResult res = engine.eval(*mod, res_pred, frame, host);
            DEMO_CHECK(res.ok());
            if (!res.value.as_bool()) {
                residual_ok = false;
                break;
            }
        }
        if (residual_ok) {
            matched_ids.push_back(row.id);
        }
    }

    const std::vector<int64_t> expected_ids = {1, 4, 6};
    DEMO_CHECK(matched_ids == expected_ids);
    DEMO_CHECK(full_eval_ids == expected_ids);

    std::printf("genquery_demo: PASS (pushdown coll='%s', min_size=%lld, matched=%zu rows)\n",
                hints.exact_coll->c_str(), static_cast<long long>(*hints.min_size),
                matched_ids.size());
    return 0;
}
