#pragma once

#include "dendron/ast.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"

#include <z3++.h>

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>

namespace dendron::smt {

struct LowerResult {
    std::optional<z3::expr> expr;
    std::string error;
    NodeId error_node = kInvalidNode;
    bool has_uninterpreted = false;

    [[nodiscard]] bool ok() const noexcept { return expr.has_value() && error.empty(); }

    static LowerResult success(z3::expr e, bool uninterpreted = false) {
        return LowerResult{std::move(e), {}, kInvalidNode, uninterpreted};
    }

    static LowerResult failure(NodeId node, std::string msg) {
        return LowerResult{std::nullopt, std::move(msg), node, false};
    }
};

class Z3LoweringContext;

/// Extension hook for dialect-specific expression ops (e.g. lithos.pep.*, insight.smt.*).
/// Return std::nullopt to indicate the node was not handled by this callback.
using DialectExprLowerer = std::function<std::optional<LowerResult>(
    Z3LoweringContext& ctx,
    NodeView node)>;

/// Coercion helpers shared by core and dialect lowerers.
[[nodiscard]] z3::expr coerce_to_bool(z3::context& ctx, const z3::expr& e);
[[nodiscard]] z3::expr coerce_to_int(z3::context& ctx, const z3::expr& e);
[[nodiscard]] z3::expr coerce_to_real(z3::context& ctx, const z3::expr& e);

/// Lowers a literal wildcard glob pattern (`*` and `?`) to an exact Z3 regex constraint.
[[nodiscard]] z3::expr glob_to_z3_in_re(z3::context& ctx,
                                        const z3::expr& str_expr,
                                        std::string_view pattern);

/// Lowers exact comma-separated token membership (trimmed of surrounding spaces)
/// against a literal needle to a Z3 regex constraint.
[[nodiscard]] z3::expr csv_contains_to_z3_in_re(z3::context& ctx,
                                                const z3::expr& csv_expr,
                                                std::string_view needle);

/// Lowers pure `core.*` Dendron expression ASTs (plus optional dialect extensions) into Z3.
class Z3LoweringContext {
public:
    Z3LoweringContext(z3::context& z3_ctx, const Schema& schema);

    [[nodiscard]] z3::context& z3_ctx() noexcept { return z3_ctx_; }
    [[nodiscard]] const Schema& schema() const noexcept { return schema_; }

    /// Installs a dialect-specific lowering callback for non-core ops (and custom `core.cmp.in` RHS).
    void set_dialect_lowerer(DialectExprLowerer fn) { dialect_lowerer_ = std::move(fn); }

    /// Lexical local variable environment (`core.control.let` / `core.control.var`).
    void bind_local(std::string name, z3::expr val);
    void unbind_local(const std::string& name);
    [[nodiscard]] std::optional<z3::expr> lookup_local(std::string_view name) const;
    [[nodiscard]] const std::map<std::string, z3::expr, std::less<>>& locals() const noexcept {
        return locals_;
    }
    void set_locals(std::map<std::string, z3::expr, std::less<>> map) {
        locals_ = std::move(map);
    }

    /// Idempotent canonical symbolic variables recorded for model extraction.
    [[nodiscard]] z3::expr bool_var(std::string_view name);
    [[nodiscard]] z3::expr int_var(std::string_view name);
    [[nodiscard]] z3::expr real_var(std::string_view name);
    [[nodiscard]] z3::expr string_var(std::string_view name);

    [[nodiscard]] const std::map<std::string, z3::expr, std::less<>>& declared_vars() const noexcept {
        return vars_;
    }

    void mark_uninterpreted() noexcept { has_uninterpreted_ = true; }
    [[nodiscard]] bool has_uninterpreted() const noexcept { return has_uninterpreted_; }

    /// Lower an expression node to a Z3 expression.
    [[nodiscard]] LowerResult lower_expr(const AstModule& mod, NodeId id);
    [[nodiscard]] LowerResult lower_expr(NodeView node);

    /// Active AstModule while lowering (useful inside DialectExprLowerer callbacks).
    [[nodiscard]] const AstModule* active_module() const noexcept { return active_mod_; }

    /// Extract concrete values for all declared symbolic variables from a SAT Z3 model.
    [[nodiscard]] std::map<std::string, std::string> extract_model(const z3::model& m) const;

private:
    z3::context& z3_ctx_;
    const Schema& schema_;
    const AstModule* active_mod_ = nullptr;
    DialectExprLowerer dialect_lowerer_;
    std::map<std::string, z3::expr, std::less<>> locals_;
    std::map<std::string, z3::expr, std::less<>> vars_;
    bool has_uninterpreted_ = false;

    OpId op_lit_null_ = kInvalidOp;
    OpId op_lit_bool_ = kInvalidOp;
    OpId op_lit_i64_ = kInvalidOp;
    OpId op_lit_f64_ = kInvalidOp;
    OpId op_lit_str_ = kInvalidOp;
    OpId op_lit_list_ = kInvalidOp;

    OpId op_all_of_ = kInvalidOp;
    OpId op_any_of_ = kInvalidOp;
    OpId op_not_ = kInvalidOp;
    OpId op_ite_ = kInvalidOp;

    OpId op_eq_ = kInvalidOp;
    OpId op_neq_ = kInvalidOp;
    OpId op_lt_ = kInvalidOp;
    OpId op_lte_ = kInvalidOp;
    OpId op_gt_ = kInvalidOp;
    OpId op_gte_ = kInvalidOp;
    OpId op_in_ = kInvalidOp;
    OpId op_prefix_ = kInvalidOp;
    OpId op_between_ = kInvalidOp;

    OpId op_add_ = kInvalidOp;
    OpId op_sub_ = kInvalidOp;
    OpId op_mul_ = kInvalidOp;
    OpId op_div_ = kInvalidOp;
    OpId op_neg_ = kInvalidOp;

    OpId op_var_ = kInvalidOp;
};

}  // namespace dendron::smt
