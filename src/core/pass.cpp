#include "dendron/pass.hpp"
#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include <algorithm>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace dendron {

namespace {

OpId find_op_or_invalid(const Schema& schema, std::string_view name) noexcept {
    if (auto id = schema.find_op(name)) {
        return *id;
    }
    return kInvalidOp;
}

SourceSpan span_for_node(const AstModule& mod, NodeId id) {
    if (id < mod.nodes.size()) {
        const Node& n = mod.nodes[id];
        if (n.span_idx != kInvalidSpan && n.span_idx < mod.spans.size()) {
            return mod.spans[n.span_idx];
        }
    }
    return SourceSpan{};
}

bool children_slice_valid(const AstModule& mod, const Node& node) noexcept {
    const uint64_t end =
        static_cast<uint64_t>(node.child_offset) + static_cast<uint64_t>(node.child_count);
    return end <= mod.children.size();
}

bool attrs_slice_valid(const AstModule& mod, const Node& node) noexcept {
    const uint64_t end =
        static_cast<uint64_t>(node.attr_offset) + static_cast<uint64_t>(node.attr_count);
    return end <= mod.attrs.size();
}

bool ptr_in_range(const void* ptr, size_t len, const void* range_begin, const void* range_end) noexcept {
    if (ptr == nullptr || range_begin == nullptr) {
        return false;
    }
    const auto* byte_ptr = static_cast<const unsigned char*>(ptr);
    const void* ptr_end = byte_ptr + len;
    const std::greater_equal<const void*> ge{};
    const std::less_equal<const void*> le{};
    return ge(ptr, range_begin) && le(ptr_end, range_end);
}

bool checked_add_i64(int64_t a, int64_t b, int64_t& out) noexcept {
#ifdef DENDRON_USE_TELOS
    return dendron_checked_add_i64(a, b, telos_mut_slice_i64{&out, 1}) != 0;
#else
    if (b > 0 && a > std::numeric_limits<int64_t>::max() - b) return false;
    if (b < 0 && a < std::numeric_limits<int64_t>::min() - b) return false;
    out = a + b;
    return true;
#endif
}

bool checked_sub_i64(int64_t a, int64_t b, int64_t& out) noexcept {
#ifdef DENDRON_USE_TELOS
    return dendron_checked_sub_i64(a, b, telos_mut_slice_i64{&out, 1}) != 0;
#else
    if (b < 0 && a > std::numeric_limits<int64_t>::max() + b) return false;
    if (b > 0 && a < std::numeric_limits<int64_t>::min() + b) return false;
    out = a - b;
    return true;
#endif
}

bool checked_mul_i64(int64_t a, int64_t b, int64_t& out) noexcept {
#ifdef DENDRON_USE_TELOS
    return dendron_checked_mul_i64(a, b, telos_mut_slice_i64{&out, 1}) != 0;
#else
    if (a == 0 || b == 0) {
        out = 0;
        return true;
    }
    if (a == -1 && b == std::numeric_limits<int64_t>::min()) return false;
    if (b == -1 && a == std::numeric_limits<int64_t>::min()) return false;
    if (a > 0) {
        if (b > 0) {
            if (a > std::numeric_limits<int64_t>::max() / b) return false;
        } else {
            if (b < std::numeric_limits<int64_t>::min() / a) return false;
        }
    } else {
        if (b > 0) {
            if (a < std::numeric_limits<int64_t>::min() / b) return false;
        } else {
            if (a < std::numeric_limits<int64_t>::max() / b) return false;
        }
    }
    out = a * b;
    return true;
#endif
}

// ============================================================================
// bind_locals implementation
// ============================================================================

struct LocalBinder {
    AstModule& mod;
    OpId op_seq = kInvalidOp;
    OpId op_if = kInvalidOp;
    OpId op_let = kInvalidOp;
    OpId op_var = kInvalidOp;
    OpId op_for_each = kInvalidOp;
    OpId op_delay = kInvalidOp;

    std::vector<std::vector<std::pair<std::string_view, uint16_t>>> scopes;
    std::vector<uint8_t> visiting;
    std::vector<uint8_t> bound_nodes;
    std::vector<uint16_t> bound_slots;
    uint32_t next_slot = 0;
    ValidationResult result;

    LocalBinder(AstModule& m, const Schema& schema)
        : mod(m),
          op_seq(find_op_or_invalid(schema, "core.control.seq")),
          op_if(find_op_or_invalid(schema, "core.control.if")),
          op_let(find_op_or_invalid(schema, "core.control.let")),
          op_var(find_op_or_invalid(schema, "core.control.var")),
          op_for_each(find_op_or_invalid(schema, "core.control.for_each")),
          op_delay(find_op_or_invalid(schema, "core.control.delay")),
          visiting(m.nodes.size(), 0),
          bound_nodes(m.nodes.size(), 0),
          bound_slots(m.nodes.size(), kInvalidSlot) {}

    std::optional<uint16_t> lookup(std::string_view name) const noexcept {
        for (auto sit = scopes.rbegin(); sit != scopes.rend(); ++sit) {
            for (auto bit = sit->rbegin(); bit != sit->rend(); ++bit) {
                if (bit->first == name) {
                    return bit->second;
                }
            }
        }
        return std::nullopt;
    }

    uint16_t bind(std::string_view name, NodeId node_id) {
        if (next_slot >= kInvalidSlot) {
            result.diagnostics.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::DomainValidationFailed,
                "Exceeded maximum number of local variable slots",
                node_id,
                span_for_node(mod, node_id),
            });
            return kInvalidSlot;
        }
        const auto slot = static_cast<uint16_t>(next_slot++);
        scopes.back().emplace_back(name, slot);
        return slot;
    }

    void walk(NodeId id) {
        if (id >= mod.nodes.size()) {
            return;
        }
        if (visiting[id] != 0) {
            return;
        }
        const Node& node = mod.nodes[id];
        if (!children_slice_valid(mod, node)) {
            return;
        }

        visiting[id] = 1;
        const std::span<const NodeId> children = NodeView(&mod, id).children();
        const OpId op = node.op;

        if (op != kInvalidOp && op == op_let) {
            if (bound_nodes[id] != 0) {
                result.diagnostics.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::DomainValidationFailed,
                    "DAG-shared 'core.control.let' node visited more than once",
                    id,
                    span_for_node(mod, id),
                });
                visiting[id] = 0;
                return;
            }
            // Evaluate initializer in the outer scope before binding.
            if (!children.empty()) {
                walk(children[0]);
            }
            if (attrs_slice_valid(mod, node)) {
                if (const AttrEntry* name_attr = NodeView(&mod, id).find_attr("name");
                    name_attr != nullptr && name_attr->value.type_id() == kTypeString) {
                    const uint16_t slot = bind(name_attr->value.as_string_view(), id);
                    bound_nodes[id] = 1;
                    bound_slots[id] = slot;
                    mod.nodes[id].local_slot = slot;
                }
            }
        } else if (op != kInvalidOp && op == op_var) {
            if (attrs_slice_valid(mod, node)) {
                if (const AttrEntry* name_attr = NodeView(&mod, id).find_attr("name");
                    name_attr != nullptr && name_attr->value.type_id() == kTypeString) {
                    const std::string_view var_name = name_attr->value.as_string_view();
                    if (auto slot = lookup(var_name)) {
                        if (bound_nodes[id] != 0 && bound_slots[id] != *slot) {
                            result.diagnostics.push_back(Diagnostic{
                                Severity::Error,
                                ErrorCode::DomainValidationFailed,
                                "DAG-shared 'core.control.var' node '" + std::string(var_name) +
                                    "' resolves to conflicting local slots",
                                id,
                                span_for_node(mod, id),
                            });
                        } else {
                            bound_nodes[id] = 1;
                            bound_slots[id] = *slot;
                            mod.nodes[id].local_slot = *slot;
                        }
                    } else {
                        result.diagnostics.push_back(Diagnostic{
                            Severity::Error,
                            ErrorCode::UnboundVariable,
                            "Unbound variable '" + std::string(var_name) + "'",
                            id,
                            span_for_node(mod, id),
                        });
                    }
                }
            }
        } else if (op != kInvalidOp && op == op_for_each) {
            if (bound_nodes[id] != 0) {
                result.diagnostics.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::DomainValidationFailed,
                    "DAG-shared 'core.control.for_each' node visited more than once",
                    id,
                    span_for_node(mod, id),
                });
                visiting[id] = 0;
                return;
            }
            // Evaluate iterable in the outer scope.
            if (!children.empty()) {
                walk(children[0]);
            }
            scopes.emplace_back();
            if (attrs_slice_valid(mod, node)) {
                if (const AttrEntry* var_attr = NodeView(&mod, id).find_attr("var");
                    var_attr != nullptr && var_attr->value.type_id() == kTypeString) {
                    const uint16_t slot = bind(var_attr->value.as_string_view(), id);
                    bound_nodes[id] = 1;
                    bound_slots[id] = slot;
                    mod.nodes[id].local_slot = slot;
                }
            }
            if (children.size() >= 2) {
                walk(children[1]);
            }
            scopes.pop_back();
        } else if (op != kInvalidOp && op == op_seq) {
            scopes.emplace_back();
            for (NodeId child_id : children) {
                walk(child_id);
            }
            scopes.pop_back();
        } else if (op != kInvalidOp && op == op_if) {
            if (!children.empty()) {
                walk(children[0]);
            }
            if (children.size() >= 2) {
                scopes.emplace_back();
                walk(children[1]);
                scopes.pop_back();
            }
            if (children.size() >= 3) {
                scopes.emplace_back();
                walk(children[2]);
                scopes.pop_back();
            }
        } else if (op != kInvalidOp && op == op_delay) {
            scopes.emplace_back();
            if (!children.empty()) {
                walk(children[0]);
            }
            scopes.pop_back();
        } else {
            for (NodeId child_id : children) {
                walk(child_id);
            }
        }

        visiting[id] = 0;
    }
};

// ============================================================================
// Reachable-node compaction helper
// ============================================================================

struct NodeMeta {
    TypeId resolved_type = kTypeVoid;
    uint16_t local_slot = kInvalidSlot;
};

AstModule compact_reachable_nodes(const AstModule& src) {
    AstBuilder builder;
    builder.set_schema_fingerprint(src.schema_fingerprint);
    std::vector<NodeMeta> meta;
    meta.reserve(src.nodes.size());
    std::vector<std::optional<NodeId>> remap(src.nodes.size());

    auto copy_node = [&](auto&& self, NodeId old_id) -> NodeId {
        if (remap[old_id].has_value()) {
            return *remap[old_id];
        }
        const Node& node = src.nodes[old_id];
        const std::span<const NodeId> old_children = NodeView(&src, old_id).children();
        std::vector<NodeId> new_children;
        new_children.reserve(old_children.size());
        for (NodeId cid : old_children) {
            new_children.push_back(self(self, cid));
        }

        auto nb = builder.node(node.op, node.category);
        for (NodeId cid : new_children) {
            nb.child(cid);
        }
        const std::span<const AttrEntry> attrs = NodeView(&src, old_id).attrs();
        for (const AttrEntry& attr : attrs) {
            nb.attr(attr.key, attr.value);
        }
        if (const SourceSpan* sp = NodeView(&src, old_id).span()) {
            nb.span(*sp);
        }
        const NodeId new_id = nb.build();
        meta.push_back(NodeMeta{node.resolved_type, node.local_slot});
        remap[old_id] = new_id;
        return new_id;
    };

    for (NodeId root_id : src.roots) {
        builder.add_root(copy_node(copy_node, root_id));
    }

    AstModule compacted = builder.build_mutable();
    const size_t count = std::min(compacted.nodes.size(), meta.size());
    for (size_t i = 0; i < count; ++i) {
        compacted.nodes[i].resolved_type = meta[i].resolved_type;
        compacted.nodes[i].local_slot = meta[i].local_slot;
    }
    return compacted;
}

// ============================================================================
// constant_fold implementation
// ============================================================================

struct FoldedNode {
    NodeId new_id = kInvalidNode;
    OpId emitted_op = kInvalidOp;
    bool is_literal = false;
    OpId literal_op = kInvalidOp;
    Value literal_val;
};

struct ConstantFolder {
    const AstModule& input;
    AstBuilder builder;
    std::vector<NodeMeta> node_meta;
    std::vector<std::optional<FoldedNode>> memo;
    std::vector<uint8_t> visiting;
    std::vector<Diagnostic> errors;
    bool did_fold = false;

    OpId op_lit_null = kInvalidOp;
    OpId op_lit_bool = kInvalidOp;
    OpId op_lit_i64 = kInvalidOp;
    OpId op_lit_f64 = kInvalidOp;
    OpId op_lit_str = kInvalidOp;
    OpId op_lit_bytes = kInvalidOp;
    OpId op_lit_list = kInvalidOp;
    OpId op_lit_map = kInvalidOp;

    OpId op_arith_add = kInvalidOp;
    OpId op_arith_sub = kInvalidOp;
    OpId op_arith_mul = kInvalidOp;
    OpId op_arith_div = kInvalidOp;
    OpId op_arith_neg = kInvalidOp;

    OpId op_logic_not = kInvalidOp;
    OpId op_logic_all_of = kInvalidOp;
    OpId op_logic_any_of = kInvalidOp;

    OpId op_cmp_eq = kInvalidOp;
    OpId op_cmp_neq = kInvalidOp;
    OpId op_cmp_lt = kInvalidOp;
    OpId op_cmp_lte = kInvalidOp;
    OpId op_cmp_gt = kInvalidOp;
    OpId op_cmp_gte = kInvalidOp;

    OpId op_ctrl_if = kInvalidOp;
    OpId op_ctrl_seq = kInvalidOp;
    OpId op_ctrl_let = kInvalidOp;

    ConstantFolder(const AstModule& mod, const Schema& schema)
        : input(mod),
          memo(mod.nodes.size()),
          visiting(mod.nodes.size(), 0),
          op_lit_null(find_op_or_invalid(schema, "core.literal.null")),
          op_lit_bool(find_op_or_invalid(schema, "core.literal.bool")),
          op_lit_i64(find_op_or_invalid(schema, "core.literal.i64")),
          op_lit_f64(find_op_or_invalid(schema, "core.literal.f64")),
          op_lit_str(find_op_or_invalid(schema, "core.literal.str")),
          op_lit_bytes(find_op_or_invalid(schema, "core.literal.bytes")),
          op_lit_list(find_op_or_invalid(schema, "core.literal.list")),
          op_lit_map(find_op_or_invalid(schema, "core.literal.map")),
          op_arith_add(find_op_or_invalid(schema, "core.arith.add")),
          op_arith_sub(find_op_or_invalid(schema, "core.arith.sub")),
          op_arith_mul(find_op_or_invalid(schema, "core.arith.mul")),
          op_arith_div(find_op_or_invalid(schema, "core.arith.div")),
          op_arith_neg(find_op_or_invalid(schema, "core.arith.neg")),
          op_logic_not(find_op_or_invalid(schema, "core.logic.not")),
          op_logic_all_of(find_op_or_invalid(schema, "core.logic.all_of")),
          op_logic_any_of(find_op_or_invalid(schema, "core.logic.any_of")),
          op_cmp_eq(find_op_or_invalid(schema, "core.cmp.eq")),
          op_cmp_neq(find_op_or_invalid(schema, "core.cmp.neq")),
          op_cmp_lt(find_op_or_invalid(schema, "core.cmp.lt")),
          op_cmp_lte(find_op_or_invalid(schema, "core.cmp.lte")),
          op_cmp_gt(find_op_or_invalid(schema, "core.cmp.gt")),
          op_cmp_gte(find_op_or_invalid(schema, "core.cmp.gte")),
          op_ctrl_if(find_op_or_invalid(schema, "core.control.if")),
          op_ctrl_seq(find_op_or_invalid(schema, "core.control.seq")),
          op_ctrl_let(find_op_or_invalid(schema, "core.control.let")) {
        builder.set_schema_fingerprint(mod.schema_fingerprint);
    }

    FoldedNode emit_literal_bool(bool v, NodeId orig_id) {
        did_fold = true;
        auto nb = builder.node(op_lit_bool, NodeCategory::Expr);
        nb.attr("value", Value::from_bool(v));
        if (const SourceSpan* sp = NodeView(&input, orig_id).span()) {
            nb.span(*sp);
        }
        const NodeId nid = nb.build();
        node_meta.push_back(NodeMeta{kTypeBool, kInvalidSlot});
        return FoldedNode{nid, op_lit_bool, true, op_lit_bool, Value::from_bool(v)};
    }

    FoldedNode emit_literal_i64(int64_t v, NodeId orig_id) {
        did_fold = true;
        auto nb = builder.node(op_lit_i64, NodeCategory::Expr);
        nb.attr("value", Value::from_i64(v));
        if (const SourceSpan* sp = NodeView(&input, orig_id).span()) {
            nb.span(*sp);
        }
        const NodeId nid = nb.build();
        node_meta.push_back(NodeMeta{kTypeInt64, kInvalidSlot});
        return FoldedNode{nid, op_lit_i64, true, op_lit_i64, Value::from_i64(v)};
    }

    FoldedNode emit_literal_f64(double v, NodeId orig_id) {
        did_fold = true;
        auto nb = builder.node(op_lit_f64, NodeCategory::Expr);
        nb.attr("value", Value::from_f64(v));
        if (const SourceSpan* sp = NodeView(&input, orig_id).span()) {
            nb.span(*sp);
        }
        const NodeId nid = nb.build();
        node_meta.push_back(NodeMeta{kTypeFloat64, kInvalidSlot});
        return FoldedNode{nid, op_lit_f64, true, op_lit_f64, Value::from_f64(v)};
    }

    FoldedNode emit_empty_seq(NodeId orig_id) {
        did_fold = true;
        auto nb = builder.node(op_ctrl_seq, NodeCategory::Stmt);
        if (const SourceSpan* sp = NodeView(&input, orig_id).span()) {
            nb.span(*sp);
        }
        const NodeId nid = nb.build();
        node_meta.push_back(NodeMeta{kTypeStmt, kInvalidSlot});
        return FoldedNode{nid, op_ctrl_seq, false, kInvalidOp, Value::null()};
    }

    FoldedNode emit_single_child_seq(NodeId child_id, NodeId orig_id) {
        did_fold = true;
        auto nb = builder.node(op_ctrl_seq, NodeCategory::Stmt);
        nb.child(child_id);
        if (const SourceSpan* sp = NodeView(&input, orig_id).span()) {
            nb.span(*sp);
        }
        const NodeId nid = nb.build();
        node_meta.push_back(NodeMeta{kTypeStmt, kInvalidSlot});
        return FoldedNode{nid, op_ctrl_seq, false, kInvalidOp, Value::null()};
    }

    bool is_numeric_literal(const FoldedNode& fn) const noexcept {
        return fn.is_literal &&
               ((op_lit_i64 != kInvalidOp && fn.literal_op == op_lit_i64) ||
                (op_lit_f64 != kInvalidOp && fn.literal_op == op_lit_f64));
    }

    double numeric_as_f64(const FoldedNode& fn) const noexcept {
        if (fn.literal_op == op_lit_f64) {
            return fn.literal_val.as_f64();
        }
        return static_cast<double>(fn.literal_val.as_i64());
    }

    std::optional<FoldedNode> try_extract_literal(NodeId orig_id, NodeId new_id) const {
        const Node& node = input.nodes[orig_id];
        const OpId op = node.op;
        if (op == kInvalidOp) {
            return std::nullopt;
        }
        if (op == op_lit_null) {
            return FoldedNode{new_id, op, true, op, Value::null()};
        }

        TypeId expected_type = kTypeVoid;
        if (op == op_lit_bool) expected_type = kTypeBool;
        else if (op == op_lit_i64) expected_type = kTypeInt64;
        else if (op == op_lit_f64) expected_type = kTypeFloat64;
        else if (op == op_lit_str) expected_type = kTypeString;
        else if (op == op_lit_bytes) expected_type = kTypeBytes;
        else if (op == op_lit_list) expected_type = kTypeList;
        else if (op == op_lit_map) expected_type = kTypeMap;
        else return std::nullopt;

        if (!attrs_slice_valid(input, node)) {
            return std::nullopt;
        }
        const AttrEntry* val_attr = NodeView(&input, orig_id).find_attr("value");
        if (val_attr == nullptr || val_attr->value.type_id() != expected_type) {
            return std::nullopt;
        }
        return FoldedNode{new_id, op, true, op, val_attr->value};
    }

    std::optional<FoldedNode> try_fold_arith_binary(OpId op,
                                                    const FoldedNode& lhs,
                                                    const FoldedNode& rhs,
                                                    NodeId orig_id) {
        if (!is_numeric_literal(lhs) || !is_numeric_literal(rhs)) {
            return std::nullopt;
        }
        const bool both_i64 = (op_lit_i64 != kInvalidOp &&
                               lhs.literal_op == op_lit_i64 &&
                               rhs.literal_op == op_lit_i64);
        if (both_i64) {
            const int64_t a = lhs.literal_val.as_i64();
            const int64_t b = rhs.literal_val.as_i64();
            int64_t res = 0;
            if (op == op_arith_add) {
                if (!checked_add_i64(a, b, res)) return std::nullopt;
                return emit_literal_i64(res, orig_id);
            }
            if (op == op_arith_sub) {
                if (!checked_sub_i64(a, b, res)) return std::nullopt;
                return emit_literal_i64(res, orig_id);
            }
            if (op == op_arith_mul) {
                if (!checked_mul_i64(a, b, res)) return std::nullopt;
                return emit_literal_i64(res, orig_id);
            }
            if (op == op_arith_div) {
                if (b == 0 || (a == std::numeric_limits<int64_t>::min() && b == -1)) {
                    return std::nullopt;
                }
                return emit_literal_i64(a / b, orig_id);
            }
            return std::nullopt;
        }

        if (op_lit_f64 == kInvalidOp) {
            return std::nullopt;
        }
        const double a = numeric_as_f64(lhs);
        const double b = numeric_as_f64(rhs);
        if (op == op_arith_add) return emit_literal_f64(a + b, orig_id);
        if (op == op_arith_sub) return emit_literal_f64(a - b, orig_id);
        if (op == op_arith_mul) return emit_literal_f64(a * b, orig_id);
        if (op == op_arith_div) {
            if (b == 0.0) {
                return std::nullopt;
            }
            return emit_literal_f64(a / b, orig_id);
        }
        return std::nullopt;
    }

    std::optional<FoldedNode> try_fold_cmp(OpId op,
                                           const FoldedNode& lhs,
                                           const FoldedNode& rhs,
                                           NodeId orig_id) {
        if (op_lit_bool == kInvalidOp || !lhs.is_literal || !rhs.is_literal) {
            return std::nullopt;
        }

        const TypeId ta = lhs.literal_val.type_id();
        const TypeId tb = rhs.literal_val.type_id();

        const bool numeric_a = (ta == kTypeInt64 || ta == kTypeFloat64);
        const bool numeric_b = (tb == kTypeInt64 || tb == kTypeFloat64);

        if (numeric_a && numeric_b && (ta == kTypeFloat64 || tb == kTypeFloat64)) {
            const double a = numeric_as_f64(lhs);
            const double b = numeric_as_f64(rhs);
            bool res = false;
            if (op == op_cmp_eq) res = (a == b);
            else if (op == op_cmp_neq) res = (a != b);
            else if (op == op_cmp_lt) res = (a < b);
            else if (op == op_cmp_lte) res = (a <= b);
            else if (op == op_cmp_gt) res = (a > b);
            else if (op == op_cmp_gte) res = (a >= b);
            return emit_literal_bool(res, orig_id);
        }

        if (ta != tb) {
            return std::nullopt;
        }

        const int cmp = Value::compare(lhs.literal_val, rhs.literal_val);
        bool res = false;
        if (op == op_cmp_eq) res = (cmp == 0);
        else if (op == op_cmp_neq) res = (cmp != 0);
        else if (op == op_cmp_lt) res = (cmp < 0);
        else if (op == op_cmp_lte) res = (cmp <= 0);
        else if (op == op_cmp_gt) res = (cmp > 0);
        else if (op == op_cmp_gte) res = (cmp >= 0);
        return emit_literal_bool(res, orig_id);
    }

    FoldedNode emit_rebuilt_node(NodeId orig_id, const std::vector<NodeId>& new_children) {
        const Node& node = input.nodes[orig_id];
        auto nb = builder.node(node.op, node.category);
        for (NodeId cid : new_children) {
            nb.child(cid);
        }
        if (attrs_slice_valid(input, node)) {
            const std::span<const AttrEntry> attrs = NodeView(&input, orig_id).attrs();
            for (const AttrEntry& attr : attrs) {
                nb.attr(attr.key, attr.value);
            }
        }
        if (const SourceSpan* sp = NodeView(&input, orig_id).span()) {
            nb.span(*sp);
        }
        const NodeId nid = nb.build();
        node_meta.push_back(NodeMeta{node.resolved_type, node.local_slot});

        if (auto lit = try_extract_literal(orig_id, nid)) {
            return *lit;
        }
        return FoldedNode{nid, node.op, false, kInvalidOp, Value::null()};
    }

    FoldedNode rewrite(NodeId old_id) {
        if (old_id >= input.nodes.size()) {
            errors.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::InvalidNodeId,
                "NodeId " + std::to_string(old_id) + " is out of bounds",
                old_id,
                SourceSpan{},
            });
            return FoldedNode{};
        }
        if (memo[old_id].has_value()) {
            return *memo[old_id];
        }
        if (visiting[old_id] != 0) {
            errors.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::CycleDetected,
                "Cycle detected involving NodeId " + std::to_string(old_id),
                old_id,
                span_for_node(input, old_id),
            });
            return FoldedNode{};
        }

        const Node& node = input.nodes[old_id];
        if (!children_slice_valid(input, node)) {
            errors.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::InvalidNodeId,
                "Node children slice is out of bounds",
                old_id,
                span_for_node(input, old_id),
            });
            return FoldedNode{};
        }

        visiting[old_id] = 1;
        const std::span<const NodeId> orig_children = NodeView(&input, old_id).children();
        const OpId op = node.op;

        // Special-case core.control.if so dead branches are not even rebuilt.
        if (op != kInvalidOp && op == op_ctrl_if && orig_children.size() >= 2) {
            const FoldedNode cond = rewrite(orig_children[0]);
            if (!errors.empty()) {
                visiting[old_id] = 0;
                return FoldedNode{};
            }
            if (cond.is_literal && op_lit_bool != kInvalidOp && cond.literal_op == op_lit_bool) {
                did_fold = true;
                FoldedNode result;
                if (cond.literal_val.as_bool()) {
                    result = rewrite(orig_children[1]);
                    if (errors.empty() &&
                        op_ctrl_let != kInvalidOp &&
                        op_ctrl_seq != kInvalidOp &&
                        result.emitted_op == op_ctrl_let) {
                        result = emit_single_child_seq(result.new_id, old_id);
                    }
                } else if (orig_children.size() >= 3) {
                    result = rewrite(orig_children[2]);
                    if (errors.empty() &&
                        op_ctrl_let != kInvalidOp &&
                        op_ctrl_seq != kInvalidOp &&
                        result.emitted_op == op_ctrl_let) {
                        result = emit_single_child_seq(result.new_id, old_id);
                    }
                } else if (op_ctrl_seq != kInvalidOp) {
                    result = emit_empty_seq(old_id);
                } else {
                    std::vector<NodeId> rebuilt_ids;
                    rebuilt_ids.reserve(orig_children.size());
                    rebuilt_ids.push_back(cond.new_id);
                    for (size_t i = 1; i < orig_children.size(); ++i) {
                        rebuilt_ids.push_back(rewrite(orig_children[i]).new_id);
                    }
                    result = emit_rebuilt_node(old_id, rebuilt_ids);
                }
                visiting[old_id] = 0;
                if (errors.empty()) {
                    memo[old_id] = result;
                }
                return result;
            }

            std::vector<NodeId> rebuilt_ids;
            rebuilt_ids.reserve(orig_children.size());
            rebuilt_ids.push_back(cond.new_id);
            for (size_t i = 1; i < orig_children.size(); ++i) {
                rebuilt_ids.push_back(rewrite(orig_children[i]).new_id);
                if (!errors.empty()) {
                    visiting[old_id] = 0;
                    return FoldedNode{};
                }
            }
            FoldedNode result = emit_rebuilt_node(old_id, rebuilt_ids);
            visiting[old_id] = 0;
            memo[old_id] = result;
            return result;
        }

        // Rewrite all children first (post-order).
        std::vector<FoldedNode> folded_children;
        std::vector<NodeId> rebuilt_ids;
        folded_children.reserve(orig_children.size());
        rebuilt_ids.reserve(orig_children.size());
        for (NodeId cid : orig_children) {
            FoldedNode fc = rewrite(cid);
            if (!errors.empty()) {
                visiting[old_id] = 0;
                return FoldedNode{};
            }
            rebuilt_ids.push_back(fc.new_id);
            folded_children.push_back(std::move(fc));
        }

        std::optional<FoldedNode> folded;

        if (op != kInvalidOp) {
            // Arithmetic binary ops
            if ((op == op_arith_add || op == op_arith_sub ||
                 op == op_arith_mul || op == op_arith_div) &&
                folded_children.size() == 2) {
                folded = try_fold_arith_binary(op, folded_children[0], folded_children[1], old_id);
            }
            // Arithmetic unary neg
            else if (op == op_arith_neg && folded_children.size() == 1 &&
                     is_numeric_literal(folded_children[0])) {
                const FoldedNode& c = folded_children[0];
                if (op_lit_i64 != kInvalidOp && c.literal_op == op_lit_i64) {
                    const int64_t a = c.literal_val.as_i64();
                    if (a != std::numeric_limits<int64_t>::min()) {
                        folded = emit_literal_i64(-a, old_id);
                    }
                } else if (op_lit_f64 != kInvalidOp && c.literal_op == op_lit_f64) {
                    folded = emit_literal_f64(-c.literal_val.as_f64(), old_id);
                }
            }
            // Logic not
            else if (op == op_logic_not && op_lit_bool != kInvalidOp &&
                     folded_children.size() == 1 &&
                     folded_children[0].is_literal &&
                     folded_children[0].literal_op == op_lit_bool) {
                folded = emit_literal_bool(!folded_children[0].literal_val.as_bool(), old_id);
            }
            // Logic all_of / any_of (only when all children are bool literals)
            else if ((op == op_logic_all_of || op == op_logic_any_of) &&
                     op_lit_bool != kInvalidOp && !folded_children.empty()) {
                const bool is_all = (op == op_logic_all_of);
                bool all_bool_literals = true;
                bool acc = is_all;

                for (const FoldedNode& fc : folded_children) {
                    if (!fc.is_literal || fc.literal_op != op_lit_bool) {
                        all_bool_literals = false;
                        break;
                    }
                    const bool bv = fc.literal_val.as_bool();
                    acc = is_all ? (acc && bv) : (acc || bv);
                }

                if (all_bool_literals) {
                    folded = emit_literal_bool(acc, old_id);
                }
            }
            // Comparison ops
            else if ((op == op_cmp_eq || op == op_cmp_neq || op == op_cmp_lt ||
                      op == op_cmp_lte || op == op_cmp_gt || op == op_cmp_gte) &&
                     folded_children.size() == 2) {
                folded = try_fold_cmp(op, folded_children[0], folded_children[1], old_id);
            }
        }

        FoldedNode result = folded.has_value()
                                ? std::move(*folded)
                                : emit_rebuilt_node(old_id, rebuilt_ids);

        visiting[old_id] = 0;
        memo[old_id] = result;
        return result;
    }
};

// ============================================================================
// normalize_in_sets implementation
// ============================================================================

struct InSetNormalizer {
    const AstModule& input;
    AstBuilder builder;
    std::vector<NodeMeta> node_meta;
    std::vector<std::optional<NodeId>> memo;
    std::vector<uint8_t> visiting;
    std::vector<Diagnostic> errors;
    OpId op_cmp_in = kInvalidOp;

    InSetNormalizer(const AstModule& mod, const Schema& schema)
        : input(mod),
          memo(mod.nodes.size()),
          visiting(mod.nodes.size(), 0),
          op_cmp_in(find_op_or_invalid(schema, "core.cmp.in")) {
        builder.set_schema_fingerprint(mod.schema_fingerprint);
    }

    NodeId rewrite(NodeId old_id) {
        if (old_id >= input.nodes.size()) {
            errors.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::InvalidNodeId,
                "NodeId " + std::to_string(old_id) + " is out of bounds",
                old_id,
                SourceSpan{},
            });
            return kInvalidNode;
        }
        if (memo[old_id].has_value()) {
            return *memo[old_id];
        }
        if (visiting[old_id] != 0) {
            errors.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::CycleDetected,
                "Cycle detected involving NodeId " + std::to_string(old_id),
                old_id,
                span_for_node(input, old_id),
            });
            return kInvalidNode;
        }

        const Node& node = input.nodes[old_id];
        if (!children_slice_valid(input, node)) {
            errors.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::InvalidNodeId,
                "Node children slice is out of bounds",
                old_id,
                span_for_node(input, old_id),
            });
            return kInvalidNode;
        }

        visiting[old_id] = 1;
        const std::span<const NodeId> orig_children = NodeView(&input, old_id).children();
        std::vector<NodeId> rebuilt_ids;
        rebuilt_ids.reserve(orig_children.size());
        for (NodeId cid : orig_children) {
            const NodeId new_cid = rewrite(cid);
            if (!errors.empty()) {
                visiting[old_id] = 0;
                return kInvalidNode;
            }
            rebuilt_ids.push_back(new_cid);
        }

        auto nb = builder.node(node.op, node.category);
        for (NodeId cid : rebuilt_ids) {
            nb.child(cid);
        }

        const bool is_cmp_in = (op_cmp_in != kInvalidOp && node.op == op_cmp_in);
        if (attrs_slice_valid(input, node)) {
            const std::span<const AttrEntry> attrs = NodeView(&input, old_id).attrs();
            for (const AttrEntry& attr : attrs) {
                if (is_cmp_in && attr.key == "set" && attr.value.type_id() == kTypeList) {
                    const ValueList& list = attr.value.as_list();
                    if (list && !list->empty()) {
                        ValueListEntries entries;
                        entries.reserve(list->size());
                        for (const Value& elem : *list) {
                            entries.push_back(elem.materialize());
                        }
                        std::sort(entries.begin(), entries.end(),
                                  [](const Value& a, const Value& b) {
                                      return Value::compare(a, b) < 0;
                                  });
                        auto new_end = std::unique(entries.begin(), entries.end(),
                                                   [](const Value& a, const Value& b) {
                                                       return Value::compare(a, b) == 0;
                                                   });
                        entries.erase(new_end, entries.end());
                        nb.attr(attr.key, Value::from_list(std::move(entries)));
                    } else {
                        nb.attr(attr.key, attr.value);
                    }
                } else {
                    nb.attr(attr.key, attr.value);
                }
            }
        }

        if (const SourceSpan* sp = NodeView(&input, old_id).span()) {
            nb.span(*sp);
        }

        const NodeId nid = nb.build();
        node_meta.push_back(NodeMeta{node.resolved_type, node.local_slot});

        visiting[old_id] = 0;
        memo[old_id] = nid;
        return nid;
    }
};

// ============================================================================
// Raw module clone helper (safe for unvalidated ASTs)
// ============================================================================

AstModule clone_module_raw(const AstModule& input) {
    AstModule out;
    out.nodes = input.nodes;
    out.children = input.children;
    out.string_pool = input.string_pool;
    out.byte_pool = input.byte_pool;
    out.spans = input.spans;
    out.roots = input.roots;
    out.schema_fingerprint = input.schema_fingerprint;

    const char* const old_str_begin = input.string_pool.data();
    const char* const old_str_end = old_str_begin + input.string_pool.size();
    const uint8_t* const old_byte_begin = input.byte_pool.data();
    const uint8_t* const old_byte_end = old_byte_begin + input.byte_pool.size();

    struct RebaseInfo {
        bool key_in_pool = false;
        size_t key_offset = 0;
        size_t key_len = 0;

        uint8_t val_kind = 0;  // 0 = materialize, 1 = str_pool, 2 = byte_pool
        size_t val_offset = 0;
        size_t val_len = 0;
    };

    std::vector<RebaseInfo> info;
    info.reserve(input.attrs.size());

    for (const AttrEntry& attr : input.attrs) {
        RebaseInfo ri;
        if (ptr_in_range(attr.key.data(), attr.key.size(), old_str_begin, old_str_end)) {
            ri.key_in_pool = true;
            ri.key_offset = static_cast<size_t>(attr.key.data() - old_str_begin);
            ri.key_len = attr.key.size();
        } else if (!attr.key.empty()) {
            ri.key_in_pool = true;
            ri.key_offset = out.string_pool.size();
            ri.key_len = attr.key.size();
            out.string_pool.insert(out.string_pool.end(),
                                   attr.key.data(),
                                   attr.key.data() + attr.key.size());
        }

        if (attr.value.is_string_view()) {
            const std::string_view sv = attr.value.as_string_view();
            if (ptr_in_range(sv.data(), sv.size(), old_str_begin, old_str_end)) {
                ri.val_kind = 1;
                ri.val_offset = static_cast<size_t>(sv.data() - old_str_begin);
                ri.val_len = sv.size();
            } else {
                ri.val_kind = 1;
                ri.val_offset = out.string_pool.size();
                ri.val_len = sv.size();
                if (!sv.empty() && sv.data() != nullptr) {
                    out.string_pool.insert(out.string_pool.end(),
                                           sv.data(),
                                           sv.data() + sv.size());
                }
            }
        } else if (attr.value.is_bytes_view()) {
            const BytesView bv = attr.value.as_bytes_view();
            if (ptr_in_range(bv.data, bv.size, old_byte_begin, old_byte_end)) {
                ri.val_kind = 2;
                ri.val_offset = static_cast<size_t>(bv.data - old_byte_begin);
                ri.val_len = bv.size;
            } else {
                ri.val_kind = 2;
                ri.val_offset = out.byte_pool.size();
                ri.val_len = bv.size;
                if (bv.size > 0 && bv.data != nullptr) {
                    out.byte_pool.insert(out.byte_pool.end(),
                                         bv.data,
                                         bv.data + bv.size);
                }
            }
        }

        info.push_back(ri);
    }

    out.attrs.reserve(input.attrs.size());
    const char* const new_str_base = out.string_pool.data();
    const uint8_t* const new_byte_base = out.byte_pool.data();

    for (size_t i = 0; i < input.attrs.size(); ++i) {
        const AttrEntry& src = input.attrs[i];
        const RebaseInfo& ri = info[i];
        AttrEntry dst;
        dst.key_id = src.key_id;
        dst.key_hash = src.key_hash;
        dst.key = (ri.key_in_pool && ri.key_len > 0)
                      ? std::string_view(new_str_base + ri.key_offset, ri.key_len)
                      : std::string_view{};

        if (ri.val_kind == 1) {
            const std::string_view sv =
                ri.val_len > 0 ? std::string_view(new_str_base + ri.val_offset, ri.val_len)
                               : std::string_view{};
            dst.value = Value::from_string_view(sv);
        } else if (ri.val_kind == 2) {
            const BytesView bv =
                ri.val_len > 0 ? BytesView{new_byte_base + ri.val_offset, ri.val_len}
                               : BytesView{};
            dst.value = Value::from_bytes_view(bv);
        } else {
            dst.value = src.value.materialize();
        }
        out.attrs.push_back(std::move(dst));
    }

    return out;
}

}  // namespace

ValidationResult bind_locals(AstModule& mod, const Schema& schema) {
    LocalBinder binder(mod, schema);
    for (NodeId root_id : mod.roots) {
        binder.scopes.emplace_back();
        binder.walk(root_id);
        binder.scopes.pop_back();
    }
    return std::move(binder.result);
}

Result<AstModule> constant_fold(const AstModule& mod, const Schema& schema) {
    ConstantFolder folder(mod, schema);
    for (NodeId root_id : mod.roots) {
        const FoldedNode folded_root = folder.rewrite(root_id);
        if (!folder.errors.empty()) {
            return Result<AstModule>::failure(std::move(folder.errors));
        }
        folder.builder.add_root(folded_root.new_id);
    }

    AstModule out = folder.builder.build_mutable();
    const size_t count = std::min(out.nodes.size(), folder.node_meta.size());
    for (size_t i = 0; i < count; ++i) {
        out.nodes[i].resolved_type = folder.node_meta[i].resolved_type;
        out.nodes[i].local_slot = folder.node_meta[i].local_slot;
    }

    if (folder.did_fold) {
        out = compact_reachable_nodes(out);
    }

    return Result<AstModule>::success(std::move(out));
}

Result<AstModule> normalize_in_sets(const AstModule& mod, const Schema& schema) {
    InSetNormalizer normalizer(mod, schema);
    for (NodeId root_id : mod.roots) {
        const NodeId new_root = normalizer.rewrite(root_id);
        if (!normalizer.errors.empty()) {
            return Result<AstModule>::failure(std::move(normalizer.errors));
        }
        normalizer.builder.add_root(new_root);
    }

    AstModule out = normalizer.builder.build_mutable();
    const size_t count = std::min(out.nodes.size(), normalizer.node_meta.size());
    for (size_t i = 0; i < count; ++i) {
        out.nodes[i].resolved_type = normalizer.node_meta[i].resolved_type;
        out.nodes[i].local_slot = normalizer.node_meta[i].local_slot;
    }
    return Result<AstModule>::success(std::move(out));
}

void PassManager::add_transform(TransformFn fn) {
    if (fn != nullptr) {
        transforms_.push_back(fn);
    }
}

void PassManager::enable_bind_locals(bool enable) {
    bind_locals_enabled_ = enable;
}

Result<std::shared_ptr<const AstModule>> PassManager::run(const AstModule& input,
                                                          const Schema& schema,
                                                          ValidationLimits limits) const {
    AstModule current = clone_module_raw(input);

    // Validate before running any transforms so untrusted deep/cyclic/malformed ASTs
    // never reach recursive transform passes.
    ValidationResult pre_val = Validator::validate(current, schema, limits);
    if (!pre_val.ok()) {
        return Result<std::shared_ptr<const AstModule>>::failure(std::move(pre_val.diagnostics));
    }

    if (!transforms_.empty()) {
        for (TransformFn fn : transforms_) {
            Result<AstModule> next = fn(current, schema);
            if (!next.ok()) {
                return Result<std::shared_ptr<const AstModule>>::failure(next.diagnostics());
            }
            current = std::move(next.value());
        }

        ValidationResult post_val = Validator::validate(current, schema, limits);
        if (!post_val.ok()) {
            return Result<std::shared_ptr<const AstModule>>::failure(std::move(post_val.diagnostics));
        }
    }

    if (bind_locals_enabled_) {
        ValidationResult bind_res = bind_locals(current, schema);
        if (!bind_res.ok()) {
            return Result<std::shared_ptr<const AstModule>>::failure(std::move(bind_res.diagnostics));
        }
    }

    auto sealed = std::make_shared<AstModule>(std::move(current));
    return Result<std::shared_ptr<const AstModule>>::success(std::move(sealed));
}

}  // namespace dendron
