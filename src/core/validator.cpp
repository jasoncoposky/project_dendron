#include "dendron/validator.hpp"
#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dendron {

namespace {

enum class DfsColor : uint8_t {
    White = 0,
    Gray = 1,
    Black = 2,
};

struct DfsFrame {
    NodeId id = kInvalidNode;
    uint32_t next_child = 0;
    uint32_t depth = 0;
    bool children_valid = false;
};

SourceSpan span_for_node(const AstModule& mod, NodeId id) {
    if (id < mod.nodes.size()) {
        const Node& n = mod.nodes[id];
        if (n.span_idx != kInvalidSpan && n.span_idx < mod.spans.size()) {
            return mod.spans[n.span_idx];
        }
    }
    return SourceSpan{};
}

void emit_error(ValidationResult& result,
                const AstModule& mod,
                ErrorCode code,
                NodeId node_id,
                std::string message) {
    result.diagnostics.push_back(Diagnostic{
        Severity::Error,
        code,
        std::move(message),
        node_id,
        span_for_node(mod, node_id),
    });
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

void collect_post_order_dfs(const AstModule& mod,
                            const ValidationLimits& limits,
                            ValidationResult& result,
                            std::vector<NodeId>& post_order) {
    std::vector<DfsColor> color(mod.nodes.size(), DfsColor::White);
    std::vector<uint32_t> subtree_height(mod.nodes.size(), 0);
    std::vector<DfsFrame> stack;

    for (NodeId root_id : mod.roots) {
        if (root_id >= mod.nodes.size()) {
            emit_error(result,
                       mod,
                       ErrorCode::InvalidNodeId,
                       root_id,
                       "Root NodeId " + std::to_string(root_id) + " is out of bounds");
            continue;
        }

        if (limits.max_depth < 1) {
            emit_error(result,
                       mod,
                       ErrorCode::DepthLimitExceeded,
                       root_id,
                       "AST depth exceeds limit " + std::to_string(limits.max_depth));
            continue;
        }

        if (color[root_id] == DfsColor::Black) {
            continue;
        }

        const bool root_children_ok = children_slice_valid(mod, mod.nodes[root_id]);
        if (!root_children_ok) {
            emit_error(result,
                       mod,
                       ErrorCode::InvalidNodeId,
                       root_id,
                       "Node children slice is out of bounds");
        }

        color[root_id] = DfsColor::Gray;
        stack.push_back(DfsFrame{root_id, 0, 1, root_children_ok});

        while (!stack.empty()) {
            DfsFrame& frame = stack.back();
            const Node& node = mod.nodes[frame.id];
            const uint32_t child_count = frame.children_valid ? node.child_count : 0u;

            if (frame.next_child < child_count) {
                const NodeId child_id = mod.children[node.child_offset + frame.next_child];
                ++frame.next_child;

                if (child_id >= mod.nodes.size()) {
                    emit_error(result,
                               mod,
                               ErrorCode::InvalidNodeId,
                               frame.id,
                               "Child NodeId " + std::to_string(child_id) + " is out of bounds");
                    continue;
                }

                if (color[child_id] == DfsColor::Gray) {
                    emit_error(result,
                               mod,
                               ErrorCode::CycleDetected,
                               child_id,
                               "Cycle detected involving NodeId " + std::to_string(child_id));
                    continue;
                }

                if (color[child_id] == DfsColor::Black) {
                    const uint64_t combined_depth = static_cast<uint64_t>(frame.depth) +
                                                    static_cast<uint64_t>(subtree_height[child_id]);
                    if (combined_depth > limits.max_depth) {
                        emit_error(result,
                                   mod,
                                   ErrorCode::DepthLimitExceeded,
                                   child_id,
                                   "AST depth " + std::to_string(combined_depth) +
                                       " via shared subtree exceeds limit " +
                                       std::to_string(limits.max_depth));
                    }
                    continue;
                }

                const uint32_t child_depth = frame.depth + 1;
                if (child_depth > limits.max_depth) {
                    emit_error(result,
                               mod,
                               ErrorCode::DepthLimitExceeded,
                               child_id,
                               "AST depth " + std::to_string(child_depth) +
                                   " exceeds limit " + std::to_string(limits.max_depth));
                    continue;
                }

                const bool child_children_ok = children_slice_valid(mod, mod.nodes[child_id]);
                if (!child_children_ok) {
                    emit_error(result,
                               mod,
                               ErrorCode::InvalidNodeId,
                               child_id,
                               "Node children slice is out of bounds");
                }

                color[child_id] = DfsColor::Gray;
                stack.push_back(DfsFrame{child_id, 0, child_depth, child_children_ok});
            } else {
                const NodeId finished_id = frame.id;
                const bool finished_children_ok = frame.children_valid;
                stack.pop_back();

                uint32_t max_child_height = 0;
                if (finished_children_ok) {
                    const Node& finished_node = mod.nodes[finished_id];
                    for (uint32_t i = 0; i < finished_node.child_count; ++i) {
                        const NodeId cid = mod.children[finished_node.child_offset + i];
                        if (cid < mod.nodes.size()) {
                            max_child_height = std::max(max_child_height, subtree_height[cid]);
                        }
                    }
                }
                subtree_height[finished_id] = 1u + max_child_height;
                color[finished_id] = DfsColor::Black;
                post_order.push_back(finished_id);
            }
        }
    }
}

void validate_node_children(const AstModule& mod,
                            NodeId id,
                            const OpDef& op_def,
                            ValidationResult& result) {
    const Node& node = mod.nodes[id];
    if (!children_slice_valid(mod, node)) {
        return;
    }

    const std::span<const NodeId> children = NodeView(&mod, id).children();
    const size_t child_count = children.size();

    if (op_def.children.mode == ChildSpec::Mode::Fixed) {
        size_t required_count = 0;
        for (const ChildSlot& slot : op_def.children.slots) {
            if (!slot.optional) {
                ++required_count;
            }
        }

        if (child_count < required_count || child_count > op_def.children.slots.size()) {
            emit_error(result,
                       mod,
                       ErrorCode::ArityMismatch,
                       id,
                       "Op '" + op_def.name + "' expects between " +
                           std::to_string(required_count) + " and " +
                           std::to_string(op_def.children.slots.size()) +
                           " children, got " + std::to_string(child_count));
        }

        const size_t check_count = std::min(child_count, op_def.children.slots.size());
        for (size_t i = 0; i < check_count; ++i) {
            const NodeId child_id = children[i];
            if (child_id < mod.nodes.size()) {
                if (mod.nodes[child_id].category != op_def.children.slots[i].category) {
                    emit_error(result,
                               mod,
                               ErrorCode::CategoryMismatch,
                               child_id,
                               "Child " + std::to_string(i) + " of op '" + op_def.name +
                                   "' has mismatched category");
                }
            }
        }
    } else {
        if (child_count < op_def.children.min_count ||
            child_count > op_def.children.max_count) {
            emit_error(result,
                       mod,
                       ErrorCode::ArityMismatch,
                       id,
                       "Variadic op '" + op_def.name + "' expects between " +
                           std::to_string(op_def.children.min_count) + " and " +
                           std::to_string(op_def.children.max_count) +
                           " children, got " + std::to_string(child_count));
        }

        for (size_t i = 0; i < child_count; ++i) {
            const NodeId child_id = children[i];
            if (child_id < mod.nodes.size()) {
                if (mod.nodes[child_id].category != op_def.children.variadic_category) {
                    emit_error(result,
                               mod,
                               ErrorCode::CategoryMismatch,
                               child_id,
                               "Variadic child " + std::to_string(i) + " of op '" +
                                   op_def.name + "' has mismatched category");
                }
            }
        }
    }
}

void validate_node_attrs(const AstModule& mod,
                         NodeId id,
                         const OpDef& op_def,
                         const ValidationLimits& limits,
                         ValidationResult& result) {
    const Node& node = mod.nodes[id];
    if (!attrs_slice_valid(mod, node)) {
        emit_error(result,
                   mod,
                   ErrorCode::InvalidNodeId,
                   id,
                   "Node attributes slice is out of bounds");
        return;
    }

    const std::span<const AttrEntry> attrs = NodeView(&mod, id).attrs();

    for (size_t i = 0; i < attrs.size(); ++i) {
        const AttrEntry& attr = attrs[i];

        for (size_t j = 0; j < i; ++j) {
            if (attrs[j].key == attr.key) {
                emit_error(result,
                           mod,
                           ErrorCode::DuplicateDefinition,
                           id,
                           "Duplicate attribute '" + std::string(attr.key) + "' on op '" +
                               op_def.name + "'");
                break;
            }
        }

        if (attr.key == "ui") {
            if (attr.value.type_id() != kTypeMap) {
                emit_error(result,
                           mod,
                           ErrorCode::AttrTypeMismatch,
                           id,
                           "Reserved attribute 'ui' must have Map type");
            }
            continue;
        }

        const AttrSpec* spec = op_def.find_attr_spec(attr.key);
        if (spec == nullptr) {
            if (!limits.allow_unknown_attrs) {
                emit_error(result,
                           mod,
                           ErrorCode::UnknownAttr,
                           id,
                           "Unknown attribute '" + std::string(attr.key) + "' on op '" +
                               op_def.name + "'");
            }
            continue;
        }

        const bool allowed_null = attr.value.is_null() && !spec->required;
        if (!allowed_null &&
            !Validator::is_type_compatible(attr.value.type_id(), spec->expected_type)) {
            emit_error(result,
                       mod,
                       ErrorCode::AttrTypeMismatch,
                       id,
                       "Attribute '" + spec->name + "' on op '" + op_def.name +
                           "' has incompatible type");
        }

        if (!spec->allowed_values.empty() && !allowed_null) {
            bool matched = false;
            for (const Value& allowed : spec->allowed_values) {
                if (attr.value == allowed) {
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                emit_error(result,
                           mod,
                           ErrorCode::EnumConstraintViolation,
                           id,
                           "Attribute '" + spec->name + "' on op '" + op_def.name +
                               "' violates allowed enum values");
            }
        }
    }

    for (const AttrSpec& spec : op_def.attrs) {
        if (!spec.required) {
            continue;
        }
        bool found = false;
        for (const AttrEntry& attr : attrs) {
            if (attr.key == spec.name) {
                found = true;
                break;
            }
        }
        if (!found) {
            emit_error(result,
                       mod,
                       ErrorCode::MissingRequiredAttr,
                       id,
                       "Missing required attribute '" + spec.name + "' on op '" +
                           op_def.name + "'");
        }
    }
}

void run_tier2_type_check(AstModule& mod,
                          const Schema& schema,
                          const std::vector<NodeId>& post_order,
                          ValidationResult& result) {
    std::vector<TypeId> child_types;
    for (NodeId id : post_order) {
        const Node& node = mod.nodes[id];
        const OpDef& op_def = schema.op_def(node.op);
        const std::span<const NodeId> children = NodeView(&mod, id).children();

        child_types.clear();
        child_types.reserve(children.size());

        for (size_t i = 0; i < children.size(); ++i) {
            const NodeId child_id = children[i];
            const TypeId actual_type = mod.nodes[child_id].resolved_type;
            child_types.push_back(actual_type);

            const TypeId expected_type =
                (op_def.children.mode == ChildSpec::Mode::Fixed)
                    ? op_def.children.slots[i].expected_type
                    : op_def.children.variadic_type;

            if (!Validator::is_type_compatible(actual_type, expected_type)) {
                emit_error(result,
                           mod,
                           ErrorCode::TypeMismatch,
                           child_id,
                           "Type mismatch for child " + std::to_string(i) + " of op '" +
                               op_def.name + "': expected " +
                               std::string(schema.type_name(expected_type)) + ", got " +
                               std::string(schema.type_name(actual_type)));
            }
        }

        TypeId resolved = op_def.return_type;
        if (op_def.type_infer != nullptr) {
            resolved = op_def.type_infer(
                NodeView(&mod, id),
                std::span<const TypeId>(child_types.data(), child_types.size()),
                result.diagnostics);
        }
        mod.nodes[id].resolved_type = resolved;
    }
}

void run_tier3_domain_validators(const AstModule& mod,
                                 const Schema& schema,
                                 const std::vector<NodeId>& post_order,
                                 ValidationResult& result) {
    for (NodeId id : post_order) {
        const OpDef& op_def = schema.op_def(mod.nodes[id].op);
        if (op_def.validator != nullptr) {
            op_def.validator(NodeView(&mod, id), result.diagnostics);
        }
    }
}

}  // namespace

bool ValidationResult::ok() const noexcept {
    for (const Diagnostic& diag : diagnostics) {
        if (diag.severity == Severity::Error) {
            return false;
        }
    }
    return true;
}

bool Validator::is_type_compatible(TypeId actual, TypeId expected) noexcept {
    return actual == kTypeAny || expected == kTypeAny || actual == expected;
}

ValidationResult Validator::validate(AstModule& mod,
                                     const Schema& schema,
                                     ValidationLimits limits) {
    mod.schema_fingerprint = 0;

    ValidationResult result;

    // Tier 1: Structural & Safety
    if (mod.nodes.size() > limits.max_nodes) {
        emit_error(result,
                   mod,
                   ErrorCode::NodeLimitExceeded,
                   kInvalidNode,
                   "AST node count " + std::to_string(mod.nodes.size()) +
                       " exceeds limit " + std::to_string(limits.max_nodes));
        return result;
    }

    std::vector<NodeId> post_order;
    post_order.reserve(mod.nodes.size());
#ifdef DENDRON_USE_TELOS
    {
        const size_t n = mod.nodes.size();
        constexpr size_t kStackFastNodes = 256;
        uint32_t coff_stk[kStackFastNodes];
        uint32_t ccnt_stk[kStackFastNodes];
        uint32_t aoff_stk[kStackFastNodes];
        uint32_t acnt_stk[kStackFastNodes];
        uint8_t color_stk[kStackFastNodes];
        uint32_t sh_stk[kStackFastNodes];
        uint32_t sid_stk[kStackFastNodes];
        uint32_t snx_stk[kStackFastNodes];
        uint32_t sdp_stk[kStackFastNodes];
        uint32_t po_stk[kStackFastNodes];
        uint32_t meta[2] = {0, 0};

        bool telos_handled = false;
        if (n > 0 && n <= kStackFastNodes) {
            for (size_t i = 0; i < n; ++i) {
                coff_stk[i] = mod.nodes[i].child_offset;
                ccnt_stk[i] = mod.nodes[i].child_count;
                aoff_stk[i] = mod.nodes[i].attr_offset;
                acnt_stk[i] = mod.nodes[i].attr_count;
            }
            const int32_t rc = dendron_validate_ast_structure(
                telos_slice_u32{coff_stk, static_cast<int64_t>(n)},
                telos_slice_u32{ccnt_stk, static_cast<int64_t>(n)},
                telos_slice_u32{aoff_stk, static_cast<int64_t>(n)},
                telos_slice_u32{acnt_stk, static_cast<int64_t>(n)},
                telos_slice_u32{mod.children.data(), static_cast<int64_t>(mod.children.size())},
                static_cast<uint32_t>(mod.attrs.size()),
                telos_slice_u32{mod.roots.data(), static_cast<int64_t>(mod.roots.size())},
                limits.max_nodes,
                limits.max_depth,
                telos_mut_slice_u8{color_stk, static_cast<int64_t>(n)},
                telos_mut_slice_u32{sh_stk, static_cast<int64_t>(n)},
                telos_mut_slice_u32{sid_stk, static_cast<int64_t>(kStackFastNodes)},
                telos_mut_slice_u32{snx_stk, static_cast<int64_t>(kStackFastNodes)},
                telos_mut_slice_u32{sdp_stk, static_cast<int64_t>(kStackFastNodes)},
                telos_mut_slice_u32{po_stk, static_cast<int64_t>(n)},
                telos_mut_slice_u32{meta, 2});
            if (rc == 0) {
                post_order.assign(po_stk, po_stk + meta[0]);
                telos_handled = true;
            }
        }
        if (!telos_handled) {
            collect_post_order_dfs(mod, limits, result, post_order);
        }
    }
#else
    collect_post_order_dfs(mod, limits, result, post_order);
#endif

    for (NodeId id : post_order) {
        const Node& node = mod.nodes[id];

        if (node.op >= schema.op_count()) {
            emit_error(result,
                       mod,
                       ErrorCode::UnknownOp,
                       id,
                       "Unknown OpId " + std::to_string(node.op));
            continue;
        }

        const OpDef& op_def = schema.op_def(node.op);

        if (node.category != op_def.category) {
            emit_error(result,
                       mod,
                       ErrorCode::CategoryMismatch,
                       id,
                       "Node category mismatch for op '" + op_def.name + "'");
        }

        validate_node_children(mod, id, op_def, result);
        validate_node_attrs(mod, id, op_def, limits, result);
    }

    if (!result.ok()) {
        return result;
    }

    // Tier 2: Gradual Static Type Checking
    run_tier2_type_check(mod, schema, post_order, result);

    // Tier 3: Dialect Domain Validators
    run_tier3_domain_validators(mod, schema, post_order, result);

    if (result.ok()) {
        mod.schema_fingerprint = schema.fingerprint();
    }

    return result;
}

}  // namespace dendron
